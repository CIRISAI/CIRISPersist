//! v62.0.3 (CIRISServer#912) — the location proof, restored onto the
//! statement layer: `ask::produce::location_proof` /
//! `location_proof_withdraw` draft it, the subject's key signs it,
//! CIRISVerify's row and family check pass it (`verdict`, as
//! `produce_drafts.rs`), the statement door lands it
//! (`Engine::put_edition2_statement`), and `ask::reads::location_proofs_of`
//! / `location_proofs_since` return it. A malformed cell is refused by the
//! producer and, signed by hand, by the door. On sqlite, and on postgres when
//! `CIRIS_PERSIST_TEST_PG_URL` is set.
#![cfg(any(feature = "sqlite", feature = "postgres"))]

#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    location_proof, location_proof_withdraw, LocationPlacement, LocationProofFacts, Pen, RoomVoice,
};
use ciris_persist::ask::reads::{location_proof_family, location_proofs_of, location_proofs_since};
use ciris_persist::federation::edition2::emit::{draft_row, key_record_draft, Draft};
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::federation::edition2::store::StatementCursor;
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
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "location-proofs").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("location-proofs-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("location-proofs".into()),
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

/// Verify's verdict over one statement: the row id when Valid; anything else
/// fails the test with Verify's answer.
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

fn cell(res: h3o::Resolution) -> String {
    h3o::LatLng::new(37.0, -122.0)
        .unwrap()
        .to_cell(res)
        .to_string()
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
}

/// The cursor of the last statement the store holds now (paging to the end).
async fn feed_end(e: &Engine) -> Option<StatementCursor> {
    let d = e.federation_directory();
    let mut cursor: Option<StatementCursor> = None;
    loop {
        let page = d
            .edition2_statements_since(cursor.as_ref(), 500)
            .await
            .expect("feed");
        match page.last() {
            Some(s) => cursor = Some(s.cursor),
            None => return cursor,
        }
    }
}

async fn run(dsn: &str, seed: [u8; 32]) {
    let p = person(seed, dsn).await;
    let e = &p.engine;
    let mut kd = KeyRecordDirectory::new();
    kd.insert(p.record.clone()).expect("record filed");
    e.put_edition2_statement(&p.record, None)
        .await
        .expect("key record kept");
    let before = feed_end(e).await;

    // A proof: verified, then landed through the door.
    let at = now_ms() - 60_000;
    let c7 = cell(h3o::Resolution::Seven);
    let facts = LocationProofFacts {
        cell_id: &c7,
        cell_resolution: 7,
        asserted_at_ms: at,
        valid_until_ms: Some(at + 30 * 86_400_000),
        placement: LocationPlacement::Commons,
    };
    let st = p
        .engine
        .sign_draft(&location_proof(&p.pen, &facts).expect("draft"))
        .await
        .unwrap();
    let row = verdict("location proof", &st, &kd);
    let out = e.put_edition2_statement(&st, None).await.expect("landed");
    assert!(
        matches!(out, StatementOutcome::Row { row_id, new: true } if row_id.0 == row),
        "{out:?}"
    );

    // By subject.
    let d = e.federation_directory();
    let got = location_proofs_of(d.as_ref(), &p.pen.iss).await.unwrap();
    assert_eq!(got.len(), 1, "{got:?}");
    let g = &got[0];
    assert_eq!(g.row.0, row);
    assert_eq!(g.subject, p.pen.iss);
    assert_eq!(g.cell_id, c7);
    assert_eq!(g.cell_resolution, 7);
    assert_eq!(g.asserted_at_ms, at);
    assert_eq!(g.valid_until_ms, Some(at + 30 * 86_400_000));
    assert_eq!(g.cohort_scope.as_deref(), Some("federation"));
    assert_eq!(g.statement, st);
    assert!(g.withdrawn_by.is_empty());

    // Since a cursor: the proof, and nothing before the cursor.
    let page = location_proofs_since(d.as_ref(), before.as_ref(), 500)
        .await
        .unwrap();
    assert_eq!(
        page.proofs.iter().map(|x| x.row.0).collect::<Vec<_>>(),
        vec![row]
    );
    assert!(page.withdrawals.is_empty());
    let after = page.next.expect("a cursor");
    assert!(location_proofs_since(d.as_ref(), Some(&after), 500)
        .await
        .unwrap()
        .proofs
        .is_empty());

    // Its author ends it: a withdrawal Verify passes, landed, read back.
    let w = p
        .engine
        .sign_draft(
            &location_proof_withdraw(&p.pen, &st, RoomVoice::Public, at + 1000).expect("draft"),
        )
        .await
        .unwrap();
    let w_row = verdict("location proof withdrawal", &w, &kd);
    // Ruling C41: the withdrawal names the proof as `refs.target`, no head.
    let Value::Tag(18, inner) = cde::decode(&w).unwrap() else {
        panic!("tag 18")
    };
    let wp = cde::decode(inner.as_array().unwrap()[2].as_bytes().unwrap()).unwrap();
    let refs = wp.get_text("refs").expect("refs");
    assert!(refs.get_text("target").is_some(), "{refs:?}");
    assert!(refs.get_text("head").is_none(), "{refs:?}");
    e.put_edition2_statement(&w, None)
        .await
        .expect("withdrawal landed");
    let got = location_proofs_of(d.as_ref(), &p.pen.iss).await.unwrap();
    assert_eq!(got.len(), 1, "a withdrawal is not a proof: {got:?}");
    assert_eq!(
        got[0].withdrawn_by.iter().map(|r| r.0).collect::<Vec<_>>(),
        vec![w_row]
    );
    let page = location_proofs_since(d.as_ref(), Some(&after), 500)
        .await
        .unwrap();
    assert_eq!(
        page.withdrawals
            .iter()
            .map(|(a, b)| (a.0, b.0))
            .collect::<Vec<_>>(),
        vec![(w_row, row)]
    );

    // Malformed: the producer refuses a finer cell, a resolution the cell
    // does not have, and uppercase hex, before anything is signed.
    let c9 = cell(h3o::Resolution::Nine);
    let up = c7.to_uppercase();
    let zero = format!("0{c7}");
    for (cid, res) in [
        (c9.as_str(), 9u8),
        (c7.as_str(), 5),
        (up.as_str(), 7),
        (zero.as_str(), 7),
    ] {
        let bad = LocationProofFacts {
            cell_id: cid,
            cell_resolution: res,
            ..facts
        };
        assert!(
            location_proof(&p.pen, &bad).is_err(),
            "producer drafted {cid} at {res}"
        );
    }
    // ... and the door refuses the same rows signed by hand (the payload
    // swapped under a good header): refused, never kept.
    let good = location_proof(&p.pen, &facts).unwrap();
    let Value::Map(members) = cde::decode(&good.payload).unwrap() else {
        panic!("payload map")
    };
    for (cid, res, why) in [
        (c9.clone(), 9u64, "rough-only"),
        (c7.clone(), 5, "disagrees"),
        (up.clone(), 7, "lowercase"),
        (zero.clone(), 7, "15 lowercase hex"),
    ] {
        let m: Vec<(Value, Value)> = members
            .iter()
            .map(|(k, v)| match k.as_text() {
                Some("cell_id") => (k.clone(), Value::Text(cid.clone())),
                Some("cell_resolution") => (k.clone(), Value::Uint(res)),
                _ => (k.clone(), v.clone()),
            })
            .collect();
        let payload = cde::encode(&Value::Map(m));
        let draft = Draft {
            sig_structure: ciris_verify_core::edition2::sig_structure(&good.protected, &payload),
            protected: good.protected.clone(),
            payload,
        };
        let bad = e.sign_draft(&draft).await.unwrap();
        let err = e
            .put_edition2_statement(&bad, None)
            .await
            .expect_err("a malformed location proof is refused");
        assert!(
            err.to_string().contains("location_proof") && err.to_string().contains(why),
            "{cid} at {res}: {err}"
        );
    }
    // Ruling C38: a proof whose attester is not its subject is refused at
    // the door (the producer cannot draft one: `sub` is always `pen.iss`).
    let other = "urn:ietf:params:oauth:ckt:sha-256:not-the-signer";
    let not_own = draft_row(
        &p.pen.kid,
        &p.pen.iss,
        other,
        "scores",
        &location_proof_family(),
        &Value::Map(members.clone()),
    )
    .expect("hand draft");
    let err = e
        .put_edition2_statement(&e.sign_draft(&not_own).await.unwrap(), None)
        .await
        .expect_err("an attester that is not the subject is refused");
    assert!(err.to_string().contains("subject's own"), "{err}");
    let got = location_proofs_of(d.as_ref(), &p.pen.iss).await.unwrap();
    assert_eq!(got.len(), 1, "nothing malformed was kept: {got:?}");

    // Ruling C38: an absent `valid_until` is indefinite, never refused.
    let forever = LocationProofFacts {
        valid_until_ms: None,
        asserted_at_ms: at + 2000,
        ..facts
    };
    let f = e
        .sign_draft(&location_proof(&p.pen, &forever).unwrap())
        .await
        .unwrap();
    let f_row = verdict("indefinite location proof", &f, &kd);
    e.put_edition2_statement(&f, None)
        .await
        .expect("indefinite proof landed");
    let got = location_proofs_of(d.as_ref(), &p.pen.iss).await.unwrap();
    let held = got.iter().find(|g| g.row.0 == f_row).expect("held");
    assert_eq!(held.valid_until_ms, None);
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_location_proof_lands_reads_back_and_a_malformed_one_is_refused() {
    run("sqlite::memory:", [0x5A; 32]).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_location_proof_lands_reads_back_and_a_malformed_one_is_refused() {
    // A database of this test's own: the since-a-cursor page reads every
    // location proof after the cursor, so a proof another test lands in a
    // shared database appears in it (seen on a CI runner).
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&uuid::Uuid::new_v4().as_bytes().repeat(2));
    run(&dsn, seed).await;
    fresh_pg::drop_pg(&base, &name).await;
}
