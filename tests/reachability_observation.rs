//! v62.9.0 (CIRISPersist#1340) — the reachability observation producer:
//! `ask::produce::reachability_observation` drafts `observation:reachability:v1`
//! (CC 3.1.9.4), the signer's key signs it, Verify's family check passes it,
//! the statement door lands it, and it reads back with its members. Also the
//! answer to the issue's question: a later observation of the same target sits
//! BESIDE the earlier one. On sqlite, and on postgres when
//! `CIRIS_PERSIST_TEST_PG_URL` is set.
#![cfg(any(feature = "sqlite", feature = "postgres"))]

#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    reachability_observation, reachability_observation_withdraw, BindingScope, Pen,
    ReachabilityObservation,
};
use ciris_persist::ask::rows::{decode_statement, load_row, Loaded};
use ciris_persist::ask::withdrawals::withdrawn_held;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::family::{
    select::Act, verify_row_in_family_with, FamilyVerdict, SelectContext, VendoredFamilyModel,
};
use ciris_verify_core::edition2::keys::KeyRecordDirectory;
use ciris_verify_core::edition2::Digest32;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn person(seed: [u8; 32], dsn: &str) -> Person {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "reach-obs").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("reach-obs-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("reach-obs".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
    }
}

fn verdict(what: &str, statement: &[u8], kd: &KeyRecordDirectory) -> Digest32 {
    let ctx = SelectContext {
        act: Some(Act::Own),
        ..SelectContext::default()
    };
    match verify_row_in_family_with(statement, kd, &VendoredFamilyModel, &ctx) {
        FamilyVerdict::Valid { row, .. } => row.row_id,
        FamilyVerdict::Waiting(m) => panic!("{what}: Verify says Waiting on {m:?}"),
        FamilyVerdict::Invalid(i) => panic!("{what}: Verify says Invalid: {i:?}"),
        FamilyVerdict::FamilyInvalid(f) => panic!("{what}: Verify says FamilyInvalid: {f:?}"),
    }
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
}

fn family() -> String {
    ciris_verify_core::namespace_match::family_id("observation:reachability")
}

fn obs<'a>(target: &'a str, score: &'a str, at: u64) -> ReachabilityObservation<'a> {
    ReachabilityObservation {
        observed: target,
        endpoint: Some("https://us.billing.example/health"),
        via: Some("vantage:eu-1"),
        score,
        latency_ms: Some(42),
        confidence: Some(0.75),
        evidence_refs: &[],
        asserted_at_ms: at,
        valid_until_ms: Some(at + 600_000),
        at: BindingScope::Federation,
    }
}

fn payload_of(d: &Draft) -> Value {
    cde::decode(&d.payload).expect("payload decodes")
}

async fn run(dsn: &str, seed: [u8; 32]) {
    let p = person(seed, dsn).await;
    let e = &p.engine;
    let mut kd = KeyRecordDirectory::new();
    kd.insert(p.record.clone()).expect("record filed");
    e.put_edition2_statement(&p.record, None)
        .await
        .expect("key record kept");
    let dir = e.federation_directory();
    let at = now_ms() - 120_000;

    // 1. Admitted at the door at the federation placement; reads back with
    //    the members set.
    let first = reachability_observation(&p.pen, &obs("service:us.billing", "operational", at))
        .expect("draft");
    let st1 = e.sign_draft(&first).await.unwrap();
    let row1 = verdict("observation", &st1, &kd);
    let out = e.put_edition2_statement(&st1, None).await.expect("landed");
    assert!(
        matches!(out, StatementOutcome::Row { row_id, new: true } if row_id.0 == row1),
        "{out:?}"
    );
    let held = dir
        .edition2_statements_about(&family(), &p.pen.iss)
        .await
        .unwrap();
    assert_eq!(held.len(), 1);
    let a = decode_statement(&held[0]).expect("decodes");
    assert_eq!(a.row_type, "scores");
    // 2. Attesting = attested = signer; witness_relation self; no subject keys.
    assert_eq!(a.iss, p.pen.iss);
    assert_eq!(a.sub, p.pen.iss);
    let text = |m: &str| {
        a.payload
            .get_text(m)
            .and_then(Value::as_text)
            .map(str::to_owned)
    };
    assert_eq!(text("witness_relation").as_deref(), Some("self"));
    assert!(a.payload.get_text("subject_key_ids").is_none());
    assert_eq!(text("observed").as_deref(), Some("service:us.billing"));
    assert_eq!(text("cohort_scope").as_deref(), Some("federation"));
    assert_eq!(
        text("endpoint").as_deref(),
        Some("https://us.billing.example/health")
    );
    assert_eq!(text("via").as_deref(), Some("vantage:eu-1"));
    assert_eq!(
        text("dimension").as_deref(),
        Some("observation:reachability:v1")
    );
    assert_eq!(
        a.payload.get_text("latency_ms").and_then(Value::as_u64),
        Some(42)
    );
    assert_eq!(
        a.payload.get_text("confidence").and_then(Value::as_u64),
        Some(750_000)
    );
    assert_eq!(
        a.payload.get_text("score").and_then(Value::as_u64),
        Some(1_000_000)
    );
    assert_eq!(a.asserted_at_ms, at);
    assert_eq!(
        a.payload.get_text("valid_until").and_then(Value::as_u64),
        Some(at + 600_000)
    );

    // 3. Each score maps to +1 / 0 / -1; a value outside the three is refused.
    let want = [
        ("operational", Value::Uint(1_000_000)),
        ("degraded", Value::Uint(0)),
        ("outage", Value::Nint(999_999)),
    ];
    for (word, v) in want {
        let d = reachability_observation(&p.pen, &obs("provider:groq", word, at)).unwrap();
        assert_eq!(payload_of(&d).get_text("score"), Some(&v), "{word}");
    }
    for bad in ["up", "", "Operational", "1", "unknown"] {
        assert!(
            reachability_observation(&p.pen, &obs("provider:groq", bad, at)).is_err(),
            "producer drafted score {bad:?}"
        );
    }
    // A federation key is not a target label; an empty label is not either.
    for bad in ["", "urn:ietf:params:oauth:ckt:sha-256:abc"] {
        assert!(reachability_observation(&p.pen, &obs(bad, "outage", at)).is_err());
    }
    let mut o = obs("provider:groq", "outage", at);
    o.confidence = Some(1.5);
    assert!(reachability_observation(&p.pen, &o).is_err());
    o.confidence = None;
    o.valid_until_ms = Some(at);
    assert!(reachability_observation(&p.pen, &o).is_err());

    // 4. THE ISSUE'S QUESTION: a later observation of the SAME target.
    let second =
        reachability_observation(&p.pen, &obs("service:us.billing", "outage", at + 60_000))
            .unwrap();
    let st2 = e.sign_draft(&second).await.unwrap();
    let row2 = verdict("second observation", &st2, &kd);
    assert_ne!(row1, row2);
    let out = e.put_edition2_statement(&st2, None).await.expect("landed");
    assert!(
        matches!(out, StatementOutcome::Row { new: true, .. }),
        "{out:?}"
    );
    let rows = dir.edition2_rows_of_family(&family()).await.unwrap();
    assert_eq!(
        rows,
        {
            let mut r = vec![RowId(row1), RowId(row2)];
            r.sort();
            r
        },
        "both observations are held, side by side"
    );
    // Neither is named by any row: the later one supersedes nothing.
    for r in [RowId(row1), RowId(row2)] {
        assert!(dir
            .edition2_rows_naming(&r, "target")
            .await
            .unwrap()
            .is_empty());
    }
    let held = dir
        .edition2_statements_about(&family(), &p.pen.iss)
        .await
        .unwrap();
    assert_eq!(
        held.len(),
        2,
        "union: every observation of the signer is read"
    );
    for h in &held {
        let x = decode_statement(h).unwrap();
        assert!(
            x.payload.get_text("refs").is_none(),
            "an observation names no row"
        );
    }

    // 5. A non-federation placement: self lands and reads back as self.
    let mut so = obs("service:eu.billing", "degraded", at + 1000);
    so.at = BindingScope::SelfScope;
    let sd = reachability_observation(&p.pen, &so).unwrap();
    assert_eq!(
        payload_of(&sd)
            .get_text("cohort_scope")
            .and_then(Value::as_text),
        Some("self")
    );
    let sst = e.sign_draft(&sd).await.unwrap();
    verdict("self-scope observation", &sst, &kd);
    e.put_edition2_statement(&sst, None)
        .await
        .expect("a self-scope observation lands");
    // A family placement states its family id.
    let mut fo = obs("service:eu.billing", "degraded", at + 2000);
    fo.at = BindingScope::Family("fam-1");
    let fd = reachability_observation(&p.pen, &fo).unwrap();
    let fp = payload_of(&fd);
    assert_eq!(
        fp.get_text("cohort_scope").and_then(Value::as_text),
        Some("family")
    );
    assert_eq!(
        fp.get_text("family_id").and_then(Value::as_text),
        Some("fam-1")
    );
    let fst = e.sign_draft(&fd).await.unwrap();
    // A placement id that is no well-formed family id is the door's refusal
    // (it names `family_id`); a placement into a real room is the host's to
    // state (CC 2.1) and is not witnessed here.
    let fout = e.put_edition2_statement(&fst, None).await;
    let err = fout.expect_err("a malformed family id is refused");
    assert!(err.to_string().contains("family_id"), "{err}");

    // 6. The way back: the signer withdraws the FIRST observation.
    let withdrawn = |row: [u8; 32]| {
        let dir = dir.clone();
        async move {
            let Loaded::Row(r) = load_row(dir.as_ref(), &RowId(row)).await.unwrap() else {
                panic!("row not held")
            };
            matches!(withdrawn_held(dir.as_ref(), &r).await.unwrap(), Ok(Some(_)))
        }
    };
    assert!(!withdrawn(row1).await && !withdrawn(row2).await);
    // Another key cannot draft a withdrawal of it.
    let other = person([0x6C; 32], "sqlite::memory:").await;
    assert!(reachability_observation_withdraw(&other.pen, &st1, at + 90_000).is_err());
    // Nor can one be hand-signed to retire it: the door refuses it, or the
    // read ignores it. Either way the row stays live.
    {
        use ciris_persist::federation::edition2::emit::draft_row;
        let good = reachability_observation_withdraw(&p.pen, &st1, at + 90_000).unwrap();
        let Value::Map(members) = cde::decode(&good.payload).unwrap() else {
            panic!("payload map")
        };
        let forged = draft_row(
            &other.pen.kid,
            &other.pen.iss,
            &p.pen.iss,
            "withdraws",
            &family(),
            &Value::Map(members),
        )
        .expect("hand draft");
        let fst = other.engine.sign_draft(&forged).await.unwrap();
        let _ = e.put_edition2_statement(&other.record, None).await;
        let _ = e.put_edition2_statement(&fst, None).await;
        assert!(
            !withdrawn(row1).await,
            "another key's withdrawal retired it"
        );
    }
    let w = reachability_observation_withdraw(&p.pen, &st1, at + 90_000).expect("draft");
    let wst = e.sign_draft(&w).await.unwrap();
    verdict("withdrawal", &wst, &kd);
    e.put_edition2_statement(&wst, None)
        .await
        .expect("withdrawal landed");
    assert!(withdrawn(row1).await, "the observation reads as withdrawn");
    assert!(!withdrawn(row2).await, "the other observation stays live");
    // Bytes stay held.
    assert_eq!(dir.edition2_voices(&RowId(row1)).await.unwrap().len(), 1);
    // A withdrawal is no observation, and a withdrawal of a withdrawal is refused.
    assert!(reachability_observation_withdraw(&p.pen, &wst, at + 91_000).is_err());
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_reachability_observation_lands_reads_back_and_sits_beside_the_earlier_one() {
    run("sqlite::memory:", [0x6B; 32]).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_reachability_observation_lands_reads_back_and_sits_beside_the_earlier_one() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&uuid::Uuid::new_v4().as_bytes().repeat(2));
    run(&dsn, seed).await;
    fresh_pg::drop_pg(&base, &name).await;
}
