//! v62.0.3 — custody receipts and small-file erasure, on BOTH backends.
//!
//! (1) The `custody:ack:v1` draft (`ask::produce::custody_ack`) is judged by
//!     CIRISVerify's row and family check, `here` and `none`; a file with no
//!     blob (its bytes in its row) gets no receipt.
//! (2) The blob gates (`ask::blobs::may_offer_blob` / `may_receive_blob`)
//!     answer the Kernel's `blob` verdicts over a real store: no receipt is
//!     `own_receipt_pending` (sender) / `sender_no_receipt` (receiver); a held
//!     `here` is `go`; a later `none` ends it; a small file is `bytes_in_row`.
//! (3) A small file's withdrawal drops its whole row: the bytes are gone, the
//!     withdrawal stays, and the row offered again is not kept
//!     (`StatementOutcome::Dropped`, CC 3.1.3.4: a deletion duty, not a
//!     refusal).
//!
//! SQLite runs in memory; Postgres runs on `CIRIS_PERSIST_TEST_PG_URL` and is
//! skipped (printed) without it. Each run's instants are fresh, so its rows
//! are new to a shared database.

#![cfg(all(feature = "sqlite", feature = "postgres"))]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::blobs::{file_row_of, may_offer_blob, may_receive_blob, own_receipt};
use ciris_persist::ask::produce::{
    content_withdraw, custody_ack, file_row, found_room, further_voice, ContentFacts, FileAddress,
    FileBody, Founder, Founding, GroupKind, Pen, Receipt, Retraction, RoomVoice,
};
use ciris_persist::federation::custody_ack::CustodyState;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_persist::present::k5::copy::{LinkFacts, Want};
use ciris_persist::present::k5::planes::LinkShaping;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::family::{
    select::Act, verify_row_in_family_with, FamilyVerdict, SelectContext, VendoredFamilyModel,
};
use ciris_verify_core::edition2::keys::KeyRecordDirectory;
use ciris_verify_core::edition2::Digest32;
use ed25519_dalek::SigningKey;
use sha2::Digest as _;
use std::sync::Arc;

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn person(seed: u8, dsn: &str) -> Person {
    person_typed(seed, dsn, "user").await
}

async fn person_typed(seed: u8, dsn: &str, ty: &str) -> Person {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "custody-receipts").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("custody-receipts-{seed}"),
        Some(Arc::new(mldsa)),
        Some("custody-receipts".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = ciris_persist::federation::edition2::produce::composite_public_key(&signer)
        .await
        .expect("key");
    let rec: Draft = key_record_draft(&key, &[ty], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
    }
}

async fn sign(p: &Person, d: &Draft) -> Vec<u8> {
    p.engine.sign_draft(d).await.expect("sign draft")
}

fn payload(statement: &[u8]) -> Value {
    let Value::Tag(18, inner) = cde::decode(statement).expect("cbor") else {
        panic!("not a statement");
    };
    cde::decode(inner.as_array().unwrap()[2].as_bytes().unwrap()).unwrap()
}

/// CIRISVerify's verdict; anything but Valid fails the test.
fn verdict(what: &str, statement: &[u8], kd: &KeyRecordDirectory) -> Digest32 {
    let ctx = SelectContext {
        act: Some(if payload(statement).get_text("author").is_some() {
            Act::Own
        } else {
            Act::Group
        }),
        ..SelectContext::default()
    };
    match verify_row_in_family_with(statement, kd, &VendoredFamilyModel, &ctx) {
        FamilyVerdict::Valid { row, .. } => row.row_id,
        other => panic!("{what}: Verify says {other:?}"),
    }
}

fn link(to: &str, whole_size: u64) -> LinkFacts<String> {
    LinkFacts {
        attributed: Some(to.to_owned()),
        key_matches_row: true,
        announced: false,
        shaping: LinkShaping::None,
        wants: Want::Bytes,
        whole_size,
    }
}

/// One backend: `dsn` and a base instant that is fresh per run.
async fn run(dsn: &str, dsn_n: &str, base: u64) {
    let a = person(0x91, dsn).await;
    let b = person(0x92, dsn).await;
    let mut kd = KeyRecordDirectory::new();
    for p in [&a, &b] {
        kd.insert(p.record.clone()).expect("record filed");
    }
    let e = &a.engine;
    for p in [&a, &b] {
        e.put_edition2_statement(&p.record, None)
            .await
            .expect("record");
    }
    let founders: Vec<Founder> = [&a, &b]
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        })
        .collect();
    let nonce: [u8; 32] = sha2::Sha256::digest(base.to_be_bytes()).into();
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "receipts",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: base,
            nonce: &nonce,
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fa = sign(&a, &founded.draft).await;
    let fb = sign(&b, &further_voice(&fa, &b.pen).expect("voice")).await;
    let head = verdict("founding", &fa, &kd);
    e.put_edition2_statement(&fa, None)
        .await
        .expect("founding a");
    e.put_edition2_statement(&fb, None)
        .await
        .expect("founding b");
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &founded.group,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: base + 1000,
    };
    let body = FileBody::Public {
        format: "text/plain",
        name: "f.txt",
        codec: None,
    };
    let dir = e.federation_directory();
    let dir = dir.as_ref();

    // ── a blob file and its receipts ──
    // Unique per run: a shared database holds earlier runs' file rows, and a
    // digest several file rows name is decided by the first that serves.
    let big: Vec<u8> = format!("blob bytes {base} ")
        .into_bytes()
        .into_iter()
        .cycle()
        .take(20_000)
        .collect();
    let sha: [u8; 32] = sha2::Sha256::digest(&big).into();
    let digest = format!("sha256:{}", hex::encode(sha));
    let fr = sign(
        &a,
        &file_row(
            &a.pen,
            FileAddress::Digest(&digest),
            big.len() as u64,
            None,
            &body,
            &facts,
        )
        .unwrap()
        .draft,
    )
    .await;
    let file = RowId(verdict("file row", &fr, &kd));
    e.put_edition2_statement(&fr, None).await.expect("file row");
    e.put_file_bytes(&file, &big).await.expect("bytes kept");
    let size = big.len() as u64;

    let to_b = link(&b.pen.iss, size);
    let to_a = link(&a.pen.iss, size);
    let offer = |held: bool| may_offer_blob(dir, &a.pen.iss, &b.pen.iss, &sha, &to_b, held);
    let receive = || may_receive_blob(dir, &b.pen.iss, &a.pen.iss, &sha, &to_a);
    assert_eq!(offer(true).await.unwrap().word(), "own_receipt_pending");
    assert_eq!(offer(false).await.unwrap().word(), "bytes_not_held");
    assert_eq!(receive().await.unwrap().word(), "sender_no_receipt");
    assert_eq!(
        may_offer_blob(
            dir,
            &a.pen.iss,
            &b.pen.iss,
            &sha,
            &link(&b.pen.iss, 100),
            true
        )
        .await
        .unwrap()
        .word(),
        "bytes_in_row",
        "a declared whole size of at most 16,384 bytes has no blob"
    );

    // The holder's own `here`, drafted from the held file row, Verify-valid.
    let here = sign(
        &a,
        &own_receipt(
            dir,
            &a.pen,
            &file,
            CustodyState::Here,
            RoomVoice::Public,
            base + 2000,
        )
        .await
        .expect("here draft"),
    )
    .await;
    verdict("custody here", &here, &kd);
    let p = payload(&here);
    assert_eq!(
        p.get_text("custody_state").and_then(Value::as_text),
        Some("here")
    );
    assert_eq!(p.get_text("size").and_then(Value::as_u64), Some(size));
    assert_eq!(
        p.get_text("cohort_scope").and_then(Value::as_text),
        Some("community"),
        "the receipt sits at its content's own scope"
    );
    assert_eq!(
        p.get_text("community_id").and_then(Value::as_text),
        Some(founded.group.as_str())
    );
    e.put_edition2_statement(&here, None)
        .await
        .expect("here kept");
    // Placement (Edge/Server need the `here` wherever the file row reaches):
    // persist's row read places the receipt by its own scope and room, the
    // file row's; a room member receives both.
    {
        use ciris_persist::ask::audience::{may_receive, MayReceive};
        let here_row = RowId::of_statement(&here).unwrap();
        assert_eq!(
            may_receive(dir, &file, &b.pen.iss).await.unwrap(),
            MayReceive::Yes
        );
        assert_eq!(
            may_receive(dir, &here_row, &b.pen.iss).await.unwrap(),
            MayReceive::Yes
        );
    }
    assert_eq!(offer(true).await.unwrap().word(), "go");
    assert_eq!(receive().await.unwrap().word(), "go");
    // v62.2.0 — the holders read: at a clear scope the receipt's signer is
    // the node itself.
    {
        use ciris_persist::ask::chunks::Holders;
        assert_eq!(
            e.file_holders(&b.pen.iss, &file).await.expect("holders"),
            Holders::Nodes(vec![a.pen.iss.clone()])
        );
        assert_eq!(
            e.file_holders(&a.pen.iss, &file).await.expect("holders"),
            Holders::Nodes(Vec::new()),
            "the asking node is left out"
        );
        assert_eq!(
            e.file_received_by(&file).await.expect("received"),
            Holders::Nodes(vec![a.pen.iss.clone()]),
            "v62.2.0: received by the node with the `here`, itself included"
        );
    }

    // A later `none` by the same holder ends the receipt.
    let none = custody_ack(
        &a.pen,
        &Receipt {
            file_statement: &fr,
            state: CustodyState::None,
            voice: RoomVoice::Public,
            asserted_at_ms: base + 3000,
        },
    )
    .expect("none draft");
    let none = sign(&a, &none).await;
    verdict("custody none", &none, &kd);
    assert!(
        payload(&none).get_text("size").is_none(),
        "a `none` carries no size"
    );
    e.put_edition2_statement(&none, None)
        .await
        .expect("none kept");
    assert_eq!(offer(true).await.unwrap().word(), "own_receipt_pending");
    assert_eq!(receive().await.unwrap().word(), "sender_no_receipt");
    assert_eq!(
        e.file_holders(&b.pen.iss, &file).await.expect("holders"),
        ciris_persist::ask::chunks::Holders::Nodes(Vec::new()),
        "a later `none` ends the holder"
    );
    assert_eq!(
        e.file_received_by(&file).await.expect("received"),
        ciris_persist::ask::chunks::Holders::Nodes(Vec::new()),
        "a later `none` ends the receipt"
    );

    // ── a small file: bytes in its row, no receipt, erased whole ──
    let small = format!("small file {base}").into_bytes();
    let small_sha: [u8; 32] = sha2::Sha256::digest(&small).into();
    let small_digest = format!("sha256:{}", hex::encode(small_sha));
    let sr = sign(
        &a,
        &file_row(
            &a.pen,
            FileAddress::Digest(&small_digest),
            small.len() as u64,
            Some(&small),
            &body,
            &facts,
        )
        .unwrap()
        .draft,
    )
    .await;
    let srow = RowId(verdict("small file row", &sr, &kd));
    e.put_edition2_statement(&sr, None)
        .await
        .expect("small file row");
    assert_eq!(
        e.file_holders(&b.pen.iss, &srow).await.expect("holders"),
        ciris_persist::ask::chunks::Holders::BytesInRow
    );
    assert!(
        e.owed_files(&a.pen.iss, None, 100, None)
            .await
            .expect("owed")
            .iter()
            .all(|o| o.row != srow),
        "v62.2.0: a file whose bytes are in its row is never owed"
    );
    assert!(
        custody_ack(
            &a.pen,
            &Receipt {
                file_statement: &sr,
                state: CustodyState::Here,
                voice: RoomVoice::Public,
                asserted_at_ms: base + 4000,
            },
        )
        .is_err(),
        "a file whose bytes ride in its row has no blob, so no receipt"
    );
    assert_eq!(
        file_row_of(dir, &srow)
            .await
            .unwrap()
            .unwrap()
            .bytes
            .as_deref(),
        Some(&small[..])
    );
    // Its bytes are answered by digest from its row; asked as a blob, the
    // Kernel answers `bytes_in_row`.
    let backend_bytes = e.file_bytes(&small_sha).await.unwrap();
    assert_eq!(backend_bytes.as_deref(), Some(&small[..]));
    assert_eq!(
        may_offer_blob(
            dir,
            &a.pen.iss,
            &b.pen.iss,
            &small_sha,
            &link(&b.pen.iss, small.len() as u64),
            true
        )
        .await
        .unwrap()
        .word(),
        "bytes_in_row"
    );
    let wd = sign(
        &a,
        &content_withdraw(
            &a.pen,
            &Retraction {
                target_statement: &sr,
                head: &head,
                voice: RoomVoice::Public,
                asserted_at_ms: base + 5000,
            },
        )
        .unwrap(),
    )
    .await;
    let wrow = RowId::of_statement(&wd).unwrap();
    e.put_edition2_statement(&wd, None)
        .await
        .expect("withdrawal kept");
    // CC 2.4: a withdrawal does not take the signer's words from the signer.
    // At the signer's own node the row (its bytes with it) stays, kept at
    // self and served to nobody.
    assert!(
        !dir.edition2_voices(&srow).await.unwrap().is_empty(),
        "the signer's own small file row is kept"
    );
    assert!(file_row_of(dir, &srow).await.unwrap().is_some());
    assert_eq!(
        e.file_bytes(&small_sha).await.unwrap().as_deref(),
        Some(&small[..]),
        "the signer's own bytes are kept"
    );
    assert!(!dir.edition2_voices(&wrow).await.unwrap().is_empty());

    // A node that is not the signer drops the whole row on the same
    // withdrawal: its bytes with it, the withdrawal stays as the record.
    let n = person(0x93, dsn_n).await;
    // This node is a server: it holds no device key of anyone, so the author's
    // own withdrawal reads as any holder's.
    n.engine
        .set_local_device_keys(Default::default())
        .await
        .expect("keys told");
    let (en, dn) = (&n.engine, n.engine.federation_directory());
    let dn = dn.as_ref();
    for st in [&a.record, &b.record, &fa, &fb, &sr] {
        en.put_edition2_statement(st, None).await.expect("replica");
    }
    assert!(file_row_of(dn, &srow).await.unwrap().is_some());
    en.put_edition2_statement(&wd, None)
        .await
        .expect("withdrawal kept at the other node");
    assert!(
        dn.edition2_voices(&srow).await.unwrap().is_empty(),
        "the withdrawn small file's whole row is dropped, its bytes with it"
    );
    assert!(file_row_of(dn, &srow).await.unwrap().is_none());
    assert_eq!(
        en.file_bytes(&small_sha).await.unwrap(),
        None,
        "the bytes are gone"
    );
    assert!(
        !dn.edition2_voices(&wrow).await.unwrap().is_empty(),
        "the withdrawal stays as the record"
    );
    let again = en
        .put_edition2_statement(&sr, None)
        .await
        .expect("an erased file row offered again is not refused");
    assert!(
        matches!(again, StatementOutcome::Dropped { new: false, .. }),
        "an erased file row offered again is not kept (CC 3.1.3.4): {:?}",
        again
    );
    assert!(dn.edition2_voices(&srow).await.unwrap().is_empty());

    // ── v62.2.0 (#1302) — a withdrawn file cuts only bytes no kept row names ──
    // The other member posts a file row of its own naming the SAME digest
    // (the address is text its author types). Both rows and the bytes are
    // held on the non-signer node. The first author withdraws: that row is
    // cut, and the bytes stay, because the other member's row names them.
    // Before this the bytes were deleted by digest and the other member's
    // file was gone from every node that read the withdrawal.
    let facts_b = ContentFacts {
        asserted_at_ms: base + 1001,
        ..facts
    };
    let fr_b = sign(
        &b,
        &file_row(
            &b.pen,
            FileAddress::Digest(&digest),
            big.len() as u64,
            None,
            &body,
            &facts_b,
        )
        .unwrap()
        .draft,
    )
    .await;
    let file_b = RowId::of_statement(&fr_b).unwrap();
    for st in [&fr, &fr_b] {
        en.put_edition2_statement(st, None).await.expect("file row");
    }
    en.put_file_bytes(&file, &big).await.expect("bytes kept");
    assert!(en.file_bytes(&sha).await.unwrap().is_some());
    let withdraw = |who: &'static str, target: Vec<u8>, at: u64| {
        let p = if who == "a" { &a } else { &b };
        async move {
            let wd = sign(
                p,
                &content_withdraw(
                    &p.pen,
                    &Retraction {
                        target_statement: &target,
                        head: &head,
                        voice: RoomVoice::Public,
                        asserted_at_ms: at,
                    },
                )
                .unwrap(),
            )
            .await;
            en.put_edition2_statement(&wd, None)
                .await
                .expect("withdrawal kept");
        }
    };
    withdraw("a", fr.clone(), base + 6000).await;
    assert_eq!(
        en.file_bytes(&sha).await.unwrap().as_deref(),
        Some(&big[..]),
        "the bytes stay: the other member's row names them"
    );
    assert!(file_row_of(dn, &file_b).await.unwrap().is_some());
    // The second author withdraws too: now nothing kept names the bytes.
    withdraw("b", fr_b.clone(), base + 6001).await;
    assert_eq!(
        en.file_bytes(&sha).await.unwrap(),
        None,
        "with both rows withdrawn the bytes are cut"
    );

    // A trace body sits in the same digest keyspace. A member's file row that
    // names a held trace's body, then withdrawn, leaves the body where it is:
    // the held `trace:complete:v1` row names it.
    #[cfg(feature = "test-anchor")]
    {
        use ciris_persist::engine::BackendDispatch;
        use ciris_persist::federation::edition2::produce::{composite_public_key, sign_row};
        use ciris_persist::ingest::{
            canonical_trace_blob, trace_anchor::admit_trace_row, trace_row_payload, SealedTrace,
            TRACE_FAMILY_ID, TRACE_ROW_TYPE,
        };
        let seed = [0x95u8; 32];
        let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "custody-receipts").unwrap();
        let agent = Arc::new(LocalSigner::from_parts(
            SigningKey::from_bytes(&seed),
            "custody-receipts-agent".into(),
            Some(Arc::new(mldsa)),
            Some("custody-receipts".into()),
        ));
        let agent_engine = Engine::with_signer_pre_genesis(agent.clone(), dsn_n)
            .await
            .expect("agent engine");
        let (_, agent_iss) = signer_identity(&agent).await.expect("identity");
        let agent_key = composite_public_key(&agent).await.expect("key");
        let agent_rec: Draft =
            key_record_draft(&agent_key, &["agent"], 0, None, None).expect("agent record draft");
        let agent_record = agent_engine
            .sign_draft(&agent_rec)
            .await
            .expect("sign agent record");
        en.put_edition2_statement(&agent_record, None)
            .await
            .expect("agent record");
        let trace = trace_of(&format!("t-1302-{base}"), 1_500_000);
        let trace_blob = canonical_trace_blob(&trace).expect("trace blob");
        let parsed: ciris_persist::schema::CompleteTrace =
            serde_json::from_slice(&trace_blob).expect("a trace");
        let trace_payload =
            trace_row_payload(&parsed, &trace_blob, &agent_iss).expect("trace payload");
        let statement = sign_row(
            &agent,
            &agent_iss,
            &agent_iss,
            TRACE_ROW_TYPE,
            TRACE_FAMILY_ID,
            &trace_payload,
        )
        .await
        .expect("trace row");
        let sealed = SealedTrace {
            statement,
            trace_blob: trace_blob.clone(),
        };
        let held = match en.backend() {
            BackendDispatch::Sqlite(b) => admit_trace_row(b.as_ref(), &sealed).await,
            #[cfg(feature = "ceg")]
            BackendDispatch::Ceg(b) => admit_trace_row(b.as_ref(), &sealed).await,
            BackendDispatch::Postgres(b) => admit_trace_row(b.as_ref(), &sealed).await,
        }
        .expect("trace row admitted");
        assert!(!held, "the trace row is admitted, not held");
        let trace_sha: [u8; 32] = sha2::Sha256::digest(&trace_blob).into();
        assert_eq!(
            en.file_bytes(&trace_sha).await.unwrap().as_deref(),
            Some(&trace_blob[..]),
            "the trace body is held"
        );
        let trace_digest = format!("sha256:{}", hex::encode(trace_sha));
        let facts_t = ContentFacts {
            asserted_at_ms: base + 1002,
            ..facts
        };
        let fr_t = sign(
            &b,
            &file_row(
                &b.pen,
                FileAddress::Digest(&trace_digest),
                20_000,
                None,
                &body,
                &facts_t,
            )
            .unwrap()
            .draft,
        )
        .await;
        let file_t = RowId::of_statement(&fr_t).unwrap();
        en.put_edition2_statement(&fr_t, None)
            .await
            .expect("a file row naming the trace body");
        assert!(file_row_of(dn, &file_t).await.unwrap().is_some());
        // A blob file's withdrawal cuts the bytes at its address and keeps
        // the row; the cut is what must leave the trace body alone.
        withdraw("b", fr_t.clone(), base + 6002).await;
        assert_eq!(
            en.file_bytes(&trace_sha).await.unwrap().as_deref(),
            Some(&trace_blob[..]),
            "the trace body stays: its trace row names it"
        );
    }
}

/// A one-component `CompleteTrace` completed at `at` (ms), as JSON.
#[cfg(feature = "test-anchor")]
fn trace_of(trace_id: &str, at: i64) -> serde_json::Value {
    use ciris_persist::schema::{
        CompleteTrace, ComponentType, ReasoningEventType, SchemaVersion, TraceComponent, TraceLevel,
    };
    let stamp = |t: i64| {
        chrono::DateTime::<chrono::Utc>::from_timestamp_millis(t)
            .unwrap()
            .to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
    };
    let mut data = serde_json::Map::new();
    data.insert("attempt_index".into(), 0.into());
    data.insert("action_executed".into(), "speak".into());
    data.insert("benefit_exchanged".into(), true.into());
    data.insert("run_kind".into(), "production".into());
    data.insert("requester_id".into(), "r".into());
    let trace = CompleteTrace {
        trace_id: trace_id.into(),
        thought_id: format!("th-{trace_id}"),
        task_id: Some("task-1302".into()),
        agent_id_hash: "custody-receipts-agent".into(),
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

fn fresh_base() -> u64 {
    // Fresh per run (rows are content-addressed): a shared database never
    // holds this run's rows from an earlier run. Kept in the past of the
    // door's clock-skew bound.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    now - 3_600_000
}

/// A database of the test's own on `CIRIS_PERSIST_TEST_PG_URL`'s server
/// (never the shared one: a seat question over every other test's rooms is
/// not this test's), dropped by [`drop_pg`].
async fn fresh_pg() -> Option<(String, String, String)> {
    let base = std::env::var("CIRIS_PERSIST_TEST_PG_URL").ok()?;
    let name = format!("t_{}", uuid::Uuid::new_v4().simple());
    let (client, conn) = tokio_postgres::connect(&base, tokio_postgres::NoTls)
        .await
        .expect("connect base");
    tokio::spawn(conn);
    client
        .batch_execute(&format!("CREATE DATABASE {name}"))
        .await
        .expect("create db");
    let (head, _) = base.rsplit_once('/').expect("a DSN with a database");
    Some((format!("{head}/{name}"), base, name))
}

async fn drop_pg(base: &str, name: &str) {
    let (client, conn) = tokio_postgres::connect(base, tokio_postgres::NoTls)
        .await
        .expect("connect base");
    tokio::spawn(conn);
    let _ = client
        .batch_execute(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
        .await;
}

/// The test body on a thread with room for it. In a debug build the frame of
/// [`run`] alone is about half of the 2 MiB a test thread has by default, and
/// the ML-DSA key check at the door takes the rest.
fn on_a_big_stack<F, Fut>(f: F)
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

#[test]
fn custody_receipts_and_small_file_erasure_sqlite() {
    on_a_big_stack(|| async {
        run("sqlite::memory:", "sqlite::memory:", fresh_base()).await;
    });
}

#[test]
fn custody_receipts_and_small_file_erasure_postgres() {
    on_a_big_stack(|| async {
        let Some((dsn, base, name)) = fresh_pg().await else {
            eprintln!("custody_receipts_and_small_file_erasure_postgres skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let (dsn_n, base_n, name_n) = fresh_pg().await.expect("a second database");
        run(&dsn, &dsn_n, fresh_base()).await;
        drop_pg(&base, &name).await;
        drop_pg(&base_n, &name_n).await;
    });
}

// ── C16: every admitted withdrawal erases; who may withdraw is the crate's ──

/// A room of `a` and `b` (founded at `base`) held on the node `e`: its
/// group id and head.
async fn room_of(e: &Engine, a: &Person, b: &Person, base: u64) -> (String, Digest32) {
    let mut kd = KeyRecordDirectory::new();
    for p in [a, b] {
        kd.insert(p.record.clone()).expect("record filed");
        e.put_edition2_statement(&p.record, None)
            .await
            .expect("record");
    }
    let founders: Vec<Founder> = [a, b]
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        })
        .collect();
    let nonce: [u8; 32] = sha2::Sha256::digest((base ^ 0x5A5A).to_be_bytes()).into();
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "withdrawals",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: base,
            nonce: &nonce,
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fa = sign(a, &founded.draft).await;
    let fb = sign(b, &further_voice(&fa, &b.pen).expect("voice")).await;
    let head = verdict("founding", &fa, &kd);
    e.put_edition2_statement(&fa, None).await.expect("fa");
    e.put_edition2_statement(&fb, None).await.expect("fb");
    (founded.group, head)
}

/// A small public file row by `pen` in the room, its payload changed by
/// `edit` before it is drafted again under the same pen.
fn small_file(
    pen: &Pen,
    group: &str,
    head: &Digest32,
    at: u64,
    edit: Edit<'_>,
) -> (Draft, [u8; 32]) {
    let small = format!("small {at}").into_bytes();
    let sha: [u8; 32] = sha2::Sha256::digest(&small).into();
    let d = file_row(
        pen,
        FileAddress::Digest(&format!("sha256:{}", hex::encode(sha))),
        small.len() as u64,
        Some(&small),
        &FileBody::Public {
            format: "text/plain",
            name: "s.txt",
            codec: None,
        },
        &ContentFacts {
            kind: GroupKind::Community,
            group,
            head,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: at,
        },
    )
    .unwrap();
    (redraft(&d.draft, pen, edit), sha)
}

/// A payload edit.
type Edit<'a> = &'a dyn Fn(&mut Vec<(Value, Value)>);

/// `d` drafted again by `pen` (its kid and iss) with its payload edited.
fn redraft(d: &Draft, pen: &Pen, edit: Edit<'_>) -> Draft {
    let Value::Map(mut m) = cde::decode(&d.payload).unwrap() else {
        panic!("payload")
    };
    edit(&mut m);
    m.sort_by_key(|(k, _)| cde::encode(k));
    let protected = cde::decode(&d.protected).unwrap();
    let text = |v: Option<&Value>| v.and_then(Value::as_text).unwrap().to_owned();
    let claims = protected.get_int(15).unwrap();
    ciris_persist::federation::edition2::emit::draft_row(
        &pen.kid,
        &pen.iss,
        &text(claims.get_int(2)),
        &text(protected.get_int(-70001)),
        &text(protected.get_int(-70002)),
        &Value::Map(m),
    )
    .unwrap()
}

fn set(m: &mut Vec<(Value, Value)>, k: &str, v: Value) {
    m.retain(|(x, _)| x.as_text() != Some(k));
    m.push((Value::Text(k.to_owned()), v));
}

async fn run_parties(dsn: &str, dsn_n: &str, base: u64) {
    use ciris_persist::ask::produce::{occurrence, Occurrence, OccurrenceKind};
    let a = person(0xA1, dsn).await;
    let b = person(0xA2, dsn).await;
    let dev = person(0xA3, dsn).await;
    // The node that erases is NOT the file's signer (CC 2.4: the signer's own
    // copy is kept at self); a, b and the device only sign.
    let n = person(0xA4, dsn_n).await;
    // This node is a server: it holds no device key of anyone, so the author's
    // own withdrawal reads as any holder's.
    n.engine
        .set_local_device_keys(Default::default())
        .await
        .expect("keys told");
    let e = &n.engine;
    let dir = e.federation_directory();
    let dir = dir.as_ref();
    let (group, head) = room_of(e, &a, &b, base).await;
    e.put_edition2_statement(&dev.record, None)
        .await
        .expect("device record");

    // Rule 2: a key the row names in `subject_key_ids` withdraws it.
    let b_key = b.pen.iss.clone();
    let (d, named_sha) = small_file(&a.pen, &group, &head, base + 100, &|m| {
        set(
            m,
            "subject_key_ids",
            Value::Array(vec![Value::Text(b_key.clone())]),
        );
    });
    let named = sign(&a, &d).await;
    let named_row = RowId::of_statement(&named).unwrap();
    e.put_edition2_statement(&named, None)
        .await
        .expect("named file");
    let w = content_withdraw(
        &a.pen,
        &Retraction {
            target_statement: &named,
            head: &head,
            voice: RoomVoice::Public,
            asserted_at_ms: base + 200,
        },
    )
    .unwrap();
    let b_iss = b.pen.iss.clone();
    let wb = sign(
        &b,
        &redraft(&w, &b.pen, &|m| {
            set(m, "author", Value::Text(b_iss.clone()))
        }),
    )
    .await;
    e.put_edition2_statement(&wb, None)
        .await
        .expect("b's withdrawal kept");
    assert!(
        dir.edition2_voices(&named_row).await.unwrap().is_empty(),
        "rule 2: the named key's withdrawal erases the row"
    );
    assert_eq!(e.file_bytes(&named_sha).await.unwrap(), None);
    assert!(matches!(
        e.put_edition2_statement(&named, None).await.unwrap(),
        StatementOutcome::Dropped { new: false, .. }
    ));

    // Rule 2 reads the party the Kernel says the withdrawal speaks for, never
    // its raw `iss`: an unheld key the row names, signing as another
    // identity's `iss` it does not speak for (`KidNotOfIss`), is no one's
    // withdrawal and erases nothing.
    let stray = person_typed(0xA5, dsn, "node").await;
    e.put_edition2_statement(&stray.record, None)
        .await
        .expect("stray record");
    let stray_key = stray.pen.iss.clone();
    let (d, _) = small_file(&a.pen, &group, &head, base + 150, &|m| {
        set(
            m,
            "subject_key_ids",
            Value::Array(vec![Value::Text(stray_key.clone())]),
        );
    });
    let named2 = sign(&a, &d).await;
    let named2_row = RowId::of_statement(&named2).unwrap();
    e.put_edition2_statement(&named2, None)
        .await
        .expect("second named file");
    let w2 = content_withdraw(
        &a.pen,
        &Retraction {
            target_statement: &named2,
            head: &head,
            voice: RoomVoice::Public,
            asserted_at_ms: base + 250,
        },
    )
    .unwrap();
    let as_b = Pen {
        kid: stray.pen.kid,
        iss: b.pen.iss.clone(),
    };
    let ws = sign(
        &stray,
        &redraft(&w2, &as_b, &|m| {
            set(m, "author", Value::Text(b_iss.clone()))
        }),
    )
    .await;
    let _ = e.put_edition2_statement(&ws, None).await;
    // Why nothing is withdrawn: the statement's voice is `KidNotOfIss`, so it
    // is no proven voice and the row never loads as a withdrawal of the file;
    // rule 2 is never asked about it.
    assert!(
        ciris_persist::ask::withdrawals::withdrawals_naming(dir, &named2_row)
            .await
            .unwrap()
            .is_empty(),
        "panicked-detail a KidNotOfIss withdrawal is a withdrawal of nothing"
    );
    assert!(
        !dir.edition2_voices(&named2_row).await.unwrap().is_empty(),
        "panicked-detail a key signing as an iss it does not speak for withdraws nothing"
    );

    // A key the row does NOT name, of another identity, erases nothing.
    let (d, _) = small_file(&a.pen, &group, &head, base + 300, &|_| {});
    let plain = sign(&a, &d).await;
    let plain_row = RowId::of_statement(&plain).unwrap();
    e.put_edition2_statement(&plain, None)
        .await
        .expect("plain file");
    let w = content_withdraw(
        &a.pen,
        &Retraction {
            target_statement: &plain,
            head: &head,
            voice: RoomVoice::Public,
            asserted_at_ms: base + 400,
        },
    )
    .unwrap();
    let wb = sign(
        &b,
        &redraft(&w, &b.pen, &|m| {
            set(m, "author", Value::Text(b_iss.clone()))
        }),
    )
    .await;
    e.put_edition2_statement(&wb, None)
        .await
        .expect("an unadmitted withdrawal is still kept");
    assert!(
        !dir.edition2_voices(&plain_row).await.unwrap().is_empty(),
        "a withdrawal the crate does not admit erases nothing"
    );

    // Rule 1 by another key of the same identity: the device, added to a's
    // self roster (its occurrence: a's voice, then the device's), then its
    // withdrawal speaking for `a`.
    let a_record = RowId::of_statement(&a.record).unwrap();
    let occ = occurrence(
        &a.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &a.pen.iss,
            occurrence_key_id: &dev.pen.iss,
            device_class: "phone",
            asserted_at_ms: base + 500,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &a_record.0,
            further_heads: &[],
            cites: &[],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: ciris_persist::ask::produce::BindingScope::SelfScope,
        },
    )
    .expect("device add");
    let oa = sign(&a, &occ).await;
    let od = sign(&dev, &further_voice(&oa, &dev.pen).unwrap()).await;
    println!(
        "occurrence, a's voice: {:?}",
        e.put_edition2_statement(&oa, None).await
    );
    println!(
        "occurrence, the device's voice: {:?}",
        e.put_edition2_statement(&od, None).await
    );
    let as_a = Pen {
        kid: dev.pen.kid,
        iss: a.pen.iss.clone(),
    };
    let wd = sign(
        &dev,
        &content_withdraw(
            &as_a,
            &Retraction {
                target_statement: &plain,
                head: &head,
                voice: RoomVoice::Public,
                asserted_at_ms: base + 600,
            },
        )
        .unwrap(),
    )
    .await;
    println!(
        "the device's withdrawal as a: {:?}",
        e.put_edition2_statement(&wd, None).await
    );
    // Rule 1 matches by the person. The device is on two lists (its own
    // first record founds one, a's add puts it on a's), and a statement names
    // the person it speaks for: here that is `a`, who added the device with
    // both signatures. `stray` above, which only claims a person, withdraws
    // nothing.
    assert!(
        dir.edition2_voices(&plain_row).await.unwrap().is_empty(),
        "rule 1: a withdrawal by another device of the author erases"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn withdrawal_parties_erase_sqlite() {
    run_parties("sqlite::memory:", "sqlite::memory:", fresh_base()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn withdrawal_parties_erase_postgres() {
    let Some((dsn, base, name)) = fresh_pg().await else {
        eprintln!("withdrawal_parties_erase_postgres skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let (dsn_n, base_n, name_n) = fresh_pg().await.expect("a second database");
    run_parties(&dsn, &dsn_n, fresh_base()).await;
    drop_pg(&base, &name).await;
    drop_pg(&base_n, &name_n).await;
}

// ── a receipt reaches whoever its file row reaches (Kernel K16/K17) ──

async fn run_reach(dsn: &str, base: u64) {
    use ciris_persist::ask::audience::{may_receive, MayReceive};
    let a = person(0xB1, dsn).await;
    let b = person(0xB2, dsn).await;
    let x = person(0xB3, dsn).await;
    let e = &a.engine;
    let (group, head) = room_of(e, &a, &b, base).await;
    e.put_edition2_statement(&x.record, None)
        .await
        .expect("x record");
    let dir = e.federation_directory();
    let dir = dir.as_ref();
    // x, outside the roster, posts a file in the room: the file row reaches
    // the roster AND its signer x.
    let big: Vec<u8> = format!("x's blob {base} ").into_bytes().repeat(2000);
    let sha: [u8; 32] = sha2::Sha256::digest(&big).into();
    let fr = sign(
        &x,
        &file_row(
            &x.pen,
            FileAddress::Digest(&format!("sha256:{}", hex::encode(sha))),
            big.len() as u64,
            None,
            &FileBody::Public {
                format: "text/plain",
                name: "x.txt",
                codec: None,
            },
            &ContentFacts {
                kind: GroupKind::Community,
                group: &group,
                head: &head,
                prev: None,
                further_prev: &[],
                answers: None,
                voice: RoomVoice::Public,
                asserted_at_ms: base + 100,
            },
        )
        .unwrap()
        .draft,
    )
    .await;
    let file = RowId::of_statement(&fr).unwrap();
    e.put_edition2_statement(&fr, None)
        .await
        .expect("x's file row");
    let here = sign(
        &a,
        &own_receipt(
            dir,
            &a.pen,
            &file,
            CustodyState::Here,
            RoomVoice::Public,
            base + 200,
        )
        .await
        .unwrap(),
    )
    .await;
    let here_row = RowId::of_statement(&here).unwrap();
    e.put_edition2_statement(&here, None)
        .await
        .expect("a's here");
    assert_eq!(
        may_receive(dir, &file, &x.pen.iss).await.unwrap(),
        MayReceive::Yes
    );
    assert_eq!(
        may_receive(dir, &here_row, &b.pen.iss).await.unwrap(),
        MayReceive::Yes,
        "a room member receives the receipt"
    );
    assert_eq!(
        may_receive(dir, &here_row, &x.pen.iss).await.unwrap(),
        MayReceive::Yes,
        "the receipt reaches x, whom its file row reaches"
    );
}

/// Expected to pass at Kernel 0.6.9 (a `Follows::Same` follower inherits the
/// followed row's placement and audience). At the pinned crate the receipt's
/// own audience (the roster and its signer) must EQUAL the file row's, so a
/// file row that reaches a key outside the roster leaves the receipt refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_receipt_reaches_whoever_its_file_row_reaches_sqlite() {
    run_reach("sqlite::memory:", fresh_base()).await;
}

/// As the sqlite case.
#[tokio::test(flavor = "multi_thread")]
async fn a_receipt_reaches_whoever_its_file_row_reaches_postgres() {
    let Some((dsn, base, name)) = fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    run_reach(&dsn, fresh_base()).await;
    drop_pg(&base, &name).await;
}

// ── v63.5.0: bytes held for another purpose are no file ──

/// The bytes of a held trace and the words of a held message stand on the blob
/// plane at their own digests, which other rows state in public. A member who
/// posts a FILE row naming such a digest is not served them: not by the gate a
/// host asks before it serves, nor by the one after it, and also where the
/// node's own receipt for that row is held. Bytes that did come for a file row
/// are served as before.
#[cfg(feature = "test-anchor")]
async fn run_purpose(dsn: &str, base: u64) {
    use ciris_persist::ask::blobs::{may_serve, MayServe};
    use ciris_persist::ask::produce::content_row;
    use ciris_persist::engine::BackendDispatch;
    use ciris_persist::federation::erasable;
    use ciris_persist::ingest::{
        canonical_trace_blob, trace_anchor::admit_trace_row, trace_row_payload, SealedTrace,
        TRACE_FAMILY_ID, TRACE_ROW_TYPE,
    };
    use ciris_persist::store::Backend as _;
    let a = person(0xD1, dsn).await;
    let b = person(0xD2, "sqlite::memory:").await;
    let agent = person_typed(0xD3, "sqlite::memory:", "agent").await;
    let e = &a.engine;
    // It holds no device key of anyone, so B's withdrawals below read as any
    // holder's, and what they may delete is deleted.
    e.set_local_device_keys(Default::default())
        .await
        .expect("keys told");
    let (group, head) = room_of(e, &a, &b, base).await;
    e.put_edition2_statement(&agent.record, None)
        .await
        .expect("agent record");
    let dir = e.federation_directory();
    let dir = dir.as_ref();
    let facts = |at: u64| ContentFacts {
        kind: GroupKind::Community,
        group: &group,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: base + at,
    };

    // A trace over 16 KiB, sealed by the agent and held whole.
    let mut trace = trace_of(&format!("t-purpose-{base}"), 1_500_000);
    trace["components"][0]["data"]["pad"] = serde_json::Value::from("x".repeat(20_000));
    let body = canonical_trace_blob(&trace).expect("trace blob");
    let parsed: ciris_persist::schema::CompleteTrace =
        serde_json::from_slice(&body).expect("a trace");
    let payload = trace_row_payload(&parsed, &body, &agent.pen.iss).expect("trace payload");
    let d = ciris_persist::federation::edition2::emit::draft_row(
        &agent.pen.kid,
        &agent.pen.iss,
        &agent.pen.iss,
        TRACE_ROW_TYPE,
        TRACE_FAMILY_ID,
        &payload,
    )
    .expect("trace draft");
    let sealed = SealedTrace {
        statement: sign(&agent, &d).await,
        trace_blob: body.clone(),
    };
    match e.backend() {
        BackendDispatch::Sqlite(s) => admit_trace_row(s.as_ref(), &sealed).await,
        #[cfg(feature = "ceg")]
        BackendDispatch::Ceg(s) => admit_trace_row(s.as_ref(), &sealed).await,
        BackendDispatch::Postgres(s) => admit_trace_row(s.as_ref(), &sealed).await,
    }
    .expect("trace row admitted");

    // A message whose words are over 16 KiB, kept beside its row.
    let words = Value::Map(vec![(
        Value::Text("text".into()),
        Value::Text("w".repeat(20_000)),
    )]);
    let m = content_row(&a.pen, "chat:message:v1", &words, &facts(100)).expect("message");
    let st = erasable::with_disclosures(&sign(&a, &m.draft).await, &m.disclosures.disclosures)
        .expect("presented");
    e.put_edition2_statement(&st, None).await.expect("message");
    let kept = m.disclosures.disclosures[0].clone();

    // And a true file, and one held since before there was a record of what
    // bytes came for.
    let file = format!("a true file {base} ").into_bytes().repeat(2_000);
    let old = format!("an old file {base} ").into_bytes().repeat(2_000);
    let old_sha: [u8; 32] = sha2::Sha256::digest(&old).into();
    match e.backend() {
        BackendDispatch::Sqlite(s) => {
            s.store_trace_blob(&old_sha, old.clone(), "federation", None, &a.pen.iss)
                .await
        }
        #[cfg(feature = "ceg")]
        BackendDispatch::Ceg(s) => {
            s.store_trace_blob(&old_sha, old.clone(), "federation", None, &a.pen.iss)
                .await
        }
        BackendDispatch::Postgres(s) => {
            s.store_trace_blob(&old_sha, old.clone(), "federation", None, &a.pen.iss)
                .await
        }
    }
    .expect("held with no record");
    // Anybody can write a trace row that states the digest of somebody's bytes.
    // It says nothing of them: it stops no file, and the erasure of the agent it
    // names takes none.
    for bytes in [&old, &kept] {
        let mut lie = trace_of(&format!("t-lie-{base}-{}", bytes.len()), 1_500_100);
        lie["components"][0]["data"]["pad"] = serde_json::Value::from("y");
        let lie: ciris_persist::schema::CompleteTrace =
            serde_json::from_value(lie).expect("a trace");
        let payload = trace_row_payload(&lie, bytes, &agent.pen.iss).expect("payload");
        let d = ciris_persist::federation::edition2::emit::draft_row(
            &agent.pen.kid,
            &agent.pen.iss,
            &agent.pen.iss,
            TRACE_ROW_TYPE,
            TRACE_FAMILY_ID,
            &payload,
        )
        .expect("draft");
        let put = e
            .put_edition2_statement(&sign(&agent, &d).await, None)
            .await;
        println!("a trace row over other bytes: {put:?}");
        let sha: [u8; 32] = sha2::Sha256::digest(bytes).into();
        let named = ciris_persist::ask::rows::rows_at_address(
            dir,
            TRACE_FAMILY_ID,
            &format!("sha256:{}", hex::encode(sha)),
        )
        .await
        .expect("read");
        assert!(!named.is_empty(), "the row is held and states the digest");
    }
    let hash = parsed.agent_id_hash.clone();
    let trace_sha: [u8; 32] = sha2::Sha256::digest(&body).into();
    let words_sha: [u8; 32] = sha2::Sha256::digest(&kept).into();

    for (n, (what, bytes, true_file)) in (0u64..).zip([
        ("a trace", body, false),
        ("a message's words", kept, false),
        ("a file", file, true),
        ("an old file", old, true),
    ]) {
        let sha: [u8; 32] = sha2::Sha256::digest(&bytes).into();
        let size = bytes.len() as u64;
        let row = |by: &Person, at: u64| {
            let d = file_row(
                &by.pen,
                FileAddress::Digest(&format!("sha256:{}", hex::encode(sha))),
                size,
                None,
                &FileBody::Public {
                    format: "text/plain",
                    name: "f.txt",
                    codec: None,
                },
                &facts(at),
            )
            .unwrap()
            .draft;
            (by.engine.clone(), d)
        };
        let (signer, d) = row(&b, 200 + n);
        let st = signer.sign_draft(&d).await.expect("sign");
        let id = RowId::of_statement(&st).unwrap();
        e.put_edition2_statement(&st, None).await.expect("b's row");
        if what == "a file" {
            e.put_file_bytes(&id, &bytes).await.expect("kept");
        }
        assert!(
            e.file_bytes(&sha).await.unwrap().is_some(),
            "{what}: the bytes are held at the digest"
        );
        let here = own_receipt(
            dir,
            &a.pen,
            &id,
            CustodyState::Here,
            RoomVoice::Public,
            base + 300 + n,
        )
        .await
        .unwrap();
        let here = sign(&a, &here).await;
        e.put_edition2_statement(&here, None).await.expect("here");
        let to_b = link(&b.pen.iss, size);
        let word = may_offer_blob(dir, &a.pen.iss, &b.pen.iss, &sha, &to_b, true)
            .await
            .unwrap()
            .word();
        let serve = may_serve(dir, &b.pen.iss, &id, &sha).await.unwrap();
        println!("{what}: offer {word}, serve {serve:?}");
        assert_eq!(
            word == "go",
            true_file,
            "{what}: the offer gate says {word}"
        );
        assert_eq!(
            matches!(serve, MayServe::Yes),
            true_file,
            "{what}: the serve gate says {serve:?}"
        );
        // B takes its row back. Only what came for that row goes with it.
        let wd = content_withdraw(
            &b.pen,
            &Retraction {
                target_statement: &st,
                head: &head,
                voice: RoomVoice::Public,
                asserted_at_ms: base + 400 + n,
            },
        )
        .unwrap();
        e.put_edition2_statement(&sign(&b, &wd).await, None)
            .await
            .expect("withdrawn");
        assert_eq!(
            e.file_bytes(&sha).await.unwrap().is_none(),
            true_file,
            "{what}: the withdrawal of a row that only named the bytes"
        );
    }
    e.delete_traces_for_agent_id_hash(&hash)
        .await
        .expect("erased");
    assert!(
        e.file_bytes(&trace_sha).await.unwrap().is_none(),
        "the agent's erasure takes the trace's body"
    );
    assert!(
        e.file_bytes(&words_sha).await.unwrap().is_some(),
        "and not the message a trace row lied about"
    );
}

#[cfg(feature = "test-anchor")]
#[test]
fn bytes_held_for_another_purpose_are_no_file_sqlite() {
    on_a_big_stack(|| async {
        run_purpose("sqlite::memory:", fresh_base()).await;
    });
}

#[cfg(feature = "test-anchor")]
#[test]
fn bytes_held_for_another_purpose_are_no_file_postgres() {
    on_a_big_stack(|| async {
        let Some((dsn, base, name)) = fresh_pg().await else {
            eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        run_purpose(&dsn, fresh_base()).await;
        drop_pg(&base, &name).await;
    });
}

// ── one blob in two rooms: a receipt follows the row at its own placement ──

/// v63.4.0 -- one blob named by a file row in each of two rooms. A receipt
/// names its blob by digest only, so both file rows name the receipt's
/// digest; the receipt follows the one that states its own placement. Each
/// room's receipt reaches that room's member and not the other room's.
async fn run_two_rooms(dsn: &str, base: u64) {
    use ciris_persist::ask::audience::{may_receive, MayReceive};
    let a = person(0xC1, dsn).await;
    let b = person(0xC2, dsn).await;
    let c = person(0xC3, dsn).await;
    let e = &a.engine;
    let (g1, h1) = room_of(e, &a, &b, base).await;
    let (g2, h2) = room_of(e, &a, &c, base + 7).await;
    let dir = e.federation_directory();
    let dir = dir.as_ref();
    let big: Vec<u8> = format!("one blob, two rooms {base} ")
        .into_bytes()
        .repeat(2000);
    let sha: [u8; 32] = sha2::Sha256::digest(&big).into();
    let mut heres = Vec::new();
    for (i, (group, head)) in [(&g1, &h1), (&g2, &h2)].into_iter().enumerate() {
        let fr = sign(
            &a,
            &file_row(
                &a.pen,
                FileAddress::Digest(&format!("sha256:{}", hex::encode(sha))),
                big.len() as u64,
                None,
                &FileBody::Public {
                    format: "text/plain",
                    name: "shared.txt",
                    codec: None,
                },
                &ContentFacts {
                    kind: GroupKind::Community,
                    group,
                    head,
                    prev: None,
                    further_prev: &[],
                    answers: None,
                    voice: RoomVoice::Public,
                    asserted_at_ms: base + 100 + i as u64,
                },
            )
            .unwrap()
            .draft,
        )
        .await;
        let file = RowId::of_statement(&fr).unwrap();
        e.put_edition2_statement(&fr, None)
            .await
            .expect("the file row");
        let here = sign(
            &a,
            &own_receipt(
                dir,
                &a.pen,
                &file,
                CustodyState::Here,
                RoomVoice::Public,
                base + 200 + i as u64,
            )
            .await
            .unwrap(),
        )
        .await;
        heres.push(RowId::of_statement(&here).unwrap());
        e.put_edition2_statement(&here, None)
            .await
            .expect("a's here");
    }
    assert_ne!(heres[0], heres[1], "one receipt per room");
    assert_eq!(
        may_receive(dir, &heres[0], &b.pen.iss).await.unwrap(),
        MayReceive::Yes,
        "the first room's receipt reaches the first room's member"
    );
    assert_eq!(
        may_receive(dir, &heres[1], &c.pen.iss).await.unwrap(),
        MayReceive::Yes,
        "the second room's receipt reaches the second room's member"
    );
    assert_ne!(
        may_receive(dir, &heres[0], &c.pen.iss).await.unwrap(),
        MayReceive::Yes,
        "the first room's receipt does not reach the second room's member"
    );
    assert_ne!(
        may_receive(dir, &heres[1], &b.pen.iss).await.unwrap(),
        MayReceive::Yes,
        "the second room's receipt does not reach the first room's member"
    );

    // A reader that resolves BOTH rooms (a host's own resolver, through the
    // public placement read): both file rows are candidates for each
    // receipt. Each receipt still follows the row that states its own
    // placement, so it is placed with its own room's roster. Followed by the
    // other room's row it would be refused (its audience is not within that
    // row's).
    use ciris_persist::ask::audience::{placement_with_roster_in, AudienceContext};
    use ciris_persist::ask::seats::{concluded_room, group_id32};
    use ciris_persist::present::k5::audience::{Audience, Placed, Placement};
    let mut rooms: Vec<(String, RowId, std::collections::BTreeSet<String>)> = Vec::new();
    for g in [&g1, &g2] {
        let cr = concluded_room(dir, &group_id32(g).expect("a group id"))
            .await
            .expect("the room concludes");
        rooms.push((g.clone(), cr.room(), cr.wrap_keys()));
    }
    let rog = |g: &str| rooms.iter().find(|(x, ..)| x == g).map(|(_, f, _)| *f);
    let roster = |f: &RowId| {
        rooms
            .iter()
            .find(|(_, x, _)| x == f)
            .map(|(.., k)| k.clone())
            .unwrap_or_default()
    };
    let ctx = AudienceContext::load(dir).await.expect("context");
    for (here, member, other) in [(&heres[0], &b, &c), (&heres[1], &c, &b)] {
        match placement_with_roster_in(dir, &ctx, here, &rog, &roster)
            .await
            .expect("placement")
        {
            Placed::Placed(Placement::TargetedRoom, Audience::Keys(ks)) => {
                assert!(
                    ks.contains(&member.pen.iss),
                    "the receipt is placed for its own room's member: {ks:?}"
                );
                assert!(
                    !ks.contains(&other.pen.iss),
                    "and not for the other room's member: {ks:?}"
                );
            }
            other => panic!("a receipt read with both rooms resolved: {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_receipt_follows_the_row_at_its_own_placement_sqlite() {
    run_two_rooms("sqlite::memory:", fresh_base()).await;
}

/// As the sqlite case.
#[tokio::test(flavor = "multi_thread")]
async fn a_receipt_follows_the_row_at_its_own_placement_postgres() {
    let Some((dsn, base, name)) = fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    run_two_rooms(&dsn, fresh_base()).await;
    drop_pg(&base, &name).await;
}

// ── the bytes are offered for the audience they were received for ──

/// v63.4.0 (CC 3.1.3.3): "a" holds a file received under B's row in the room
/// of A and B. C, who shares another room with A, posts a row there naming the
/// same digest: C has never seen the bytes. A does not offer them for C's row,
/// whatever receipts are held, and still offers them to B. The bytes then
/// reach A under C's row too, so C had them: A offers them for it.
async fn run_received_under(dsn: &str, base: u64) {
    let a = person(0xD1, dsn).await;
    let b = person(0xD2, dsn).await;
    let c = person(0xD3, dsn).await;
    let e = &a.engine;
    let (g1, h1) = room_of(e, &a, &b, base).await;
    let (g2, h2) = room_of(e, &a, &c, base + 7).await;
    let dir = e.federation_directory();
    let dir = dir.as_ref();
    let big: Vec<u8> = format!("received under one row {base} ")
        .into_bytes()
        .repeat(2000);
    let sha: [u8; 32] = sha2::Sha256::digest(&big).into();
    let mut files = Vec::new();
    for (i, (by, group, head)) in [(&b, &g1, &h1), (&c, &g2, &h2)].into_iter().enumerate() {
        let fr = sign(
            by,
            &file_row(
                &by.pen,
                FileAddress::Digest(&format!("sha256:{}", hex::encode(sha))),
                big.len() as u64,
                None,
                &FileBody::Public {
                    format: "text/plain",
                    name: "one.txt",
                    codec: None,
                },
                &ContentFacts {
                    kind: GroupKind::Community,
                    group,
                    head,
                    prev: None,
                    further_prev: &[],
                    answers: None,
                    voice: RoomVoice::Public,
                    asserted_at_ms: base + 100 + i as u64,
                },
            )
            .unwrap()
            .draft,
        )
        .await;
        e.put_edition2_statement(&fr, None).await.expect("file row");
        files.push(RowId::of_statement(&fr).unwrap());
    }
    e.put_file_bytes(&files[0], &big).await.expect("B's file");
    // A `here` for each row: a receipt already signed makes no offer.
    for (i, f) in files.iter().enumerate() {
        let d = own_receipt(
            dir,
            &a.pen,
            f,
            CustodyState::Here,
            RoomVoice::Public,
            base + 200 + i as u64,
        )
        .await
        .unwrap();
        e.put_edition2_statement(&sign(&a, &d).await, None)
            .await
            .expect("a's here");
    }
    let offer = |to: &Person| {
        let (to, size) = (to.pen.iss.clone(), big.len() as u64);
        let (me, sha) = (a.pen.iss.clone(), sha);
        async move {
            may_offer_blob(dir, &me, &to, &sha, &link(&to, size), true)
                .await
                .expect("the gate answers")
                .word()
                .to_owned()
        }
    };
    assert_eq!(offer(&b).await, "go", "the room it was received for");
    assert_eq!(
        offer(&c).await,
        "custody_not_for_audience",
        "a row that only names the digest draws no bytes"
    );
    e.put_file_bytes(&files[1], &big).await.expect("C's file");
    assert_eq!(offer(&c).await, "go", "received under C's row as well");
    assert_eq!(offer(&b).await, "go", "and still for B's");
}

#[tokio::test(flavor = "multi_thread")]
async fn bytes_are_offered_for_the_row_they_came_under_sqlite() {
    run_received_under("sqlite::memory:", fresh_base()).await;
}

/// As the sqlite case.
#[tokio::test(flavor = "multi_thread")]
async fn bytes_are_offered_for_the_row_they_came_under_postgres() {
    let Some((dsn, base, name)) = fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    run_received_under(&dsn, fresh_base()).await;
    drop_pg(&base, &name).await;
}

// ── C24: the kept list binds rules 2 to 4, never the signer ──

/// A row of `family` (a registry pattern) by `a`, naming `b` in
/// `subject_key_ids`, and the Kernel's answer for it over one withdrawal by
/// `b` (rule 2) and then over one by `a` (rule 1).
async fn kept_case(a: &Person, b: &Person, family: &str, dimension: &str, at: u64) -> (bool, bool) {
    use ciris_persist::ask::withdrawals::withdrawn_over;
    use ciris_persist::present::PRow;
    let dir = a.engine.federation_directory();
    let dir = dir.as_ref();
    let t = |s: &str| Value::Text(s.to_owned());
    let mut m = vec![
        (t("author"), t(&a.pen.iss)),
        (t("asserted_at"), Value::Uint(at)),
        (t("dimension"), t(dimension)),
        (t("cohort_scope"), t("federation")),
        (t("subject_key_ids"), Value::Array(vec![t(&b.pen.iss)])),
    ];
    m.sort_by_key(|(k, _)| cde::encode(k));
    let d = ciris_persist::federation::edition2::emit::draft_row(
        &a.pen.kid,
        &a.pen.iss,
        &a.pen.iss,
        "scores",
        &ciris_verify_core::namespace_match::family_id(family),
        &Value::Map(m),
    )
    .unwrap();
    let target_st = sign(a, &d).await;
    let present = |st: &[u8]| {
        let v = ciris_persist::ask::rows::decode_statement(st).expect("decodes");
        PRow::from_voices(&[v], &[None]).expect("presents")
    };
    let target = present(&target_st);
    // The withdrawal's head is a row this node holds (a withdrawal is read
    // over its own past, so an unheld head would make the reading wait).
    let head = RowId::of_statement(&a.record).expect("a row id").0;
    let w = content_withdraw(
        &a.pen,
        &Retraction {
            target_statement: &target_st,
            head: &head,
            voice: RoomVoice::Public,
            asserted_at_ms: at + 1,
        },
    )
    .unwrap();
    let b_iss = b.pen.iss.clone();
    let by_b = present(
        &sign(
            b,
            &redraft(&w, &b.pen, &|m| {
                set(m, "author", Value::Text(b_iss.clone()))
            }),
        )
        .await,
    );
    let by_a = present(&sign(a, &w).await);
    let gone = |r: &Result<_, _>| matches!(r, Ok(Ok(Some(_))));
    (
        gone(&withdrawn_over(dir, &target, &[by_b]).await),
        gone(&withdrawn_over(dir, &target, &[by_a]).await),
    )
}

async fn run_kept(dsn: &str) {
    let a = person(0xC1, dsn).await;
    let b = person(0xC2, dsn).await;
    for p in [&a, &b] {
        a.engine
            .put_edition2_statement(&p.record, None)
            .await
            .expect("record");
    }
    // `capacity:{factor}`: subject_may_withdraw false, on the kept list.
    let (by_subject, by_signer) =
        kept_case(&a, &b, "capacity:{factor}", "capacity:uptime:v1", 7_000).await;
    assert!(
        !by_subject,
        "a named subject does not withdraw a kept-list row (rule 2)"
    );
    assert!(by_signer, "its signer does (rule 1)");
    // `chat:*`: subject_may_withdraw true, so the named subject does.
    let (by_subject, by_signer) = kept_case(&a, &b, "chat:*", "chat:message:v1", 7_100).await;
    assert!(
        by_subject,
        "a named subject withdraws a row off the kept list (rule 2)"
    );
    assert!(by_signer);
    // And so they do where their key says of itself besides that it is a machine's: that takes
    // nothing back of what they withdrew (CIRISConstitution#335).
    for (seed, what) in [(0xE7, "agent"), (0xE8, "node")] {
        let c = person(seed, dsn).await;
        let word = person_typed(seed, "sqlite::memory:", what).await.record;
        for st in [&c.record, &word] {
            let kept = a.engine.put_edition2_statement(st, None).await;
            kept.expect("the door keeps both records of the key");
        }
        let said = kept_case(&a, &c, "chat:*", "chat:message:v1", 7_200).await;
        assert_eq!(said, (true, true), "{what}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_kept_list_binds_named_parties_not_the_signer_sqlite() {
    run_kept("sqlite::memory:").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_kept_list_binds_named_parties_not_the_signer_postgres() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    run_kept(&dsn).await;
}
