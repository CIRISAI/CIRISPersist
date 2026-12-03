//! v62.0.3 lane ACCORD: the accord's pipeline grant (the CI-key co-scrub of
//! CC 3.1.2.1 on v62) and the owner's acceptance of it.
//!
//! (a) PRODUCER: `ask::produce::pipeline_grant` and `grant_acceptance` state
//!     the members of the CDDL rules `trust-confers` and `membership-reply`
//!     as the Constitution rules them (CC 3.1.2.1), and are well formed rows.
//!     No minted vector of either row exists. The door's own refusals are
//!     stated by the rule they enforce.
//! (b) READ: `Engine::root_grant_confers` asks the kernel
//!     (`Root::grant_in_force`) on the REAL genesis. A grant voiced by a key
//!     that is no holder of the bundle concludes nothing, so it is refused;
//!     the success path needs the holders' keys and is not witnessed here.

#![cfg(feature = "sqlite")]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::accord_root::GrantRefusal;
use ciris_persist::ask::produce::{
    grant_acceptance, pipeline_grant, Pen, ACCEPTANCE_BY_GRANTEE, PIPELINE_GRANT_OUT_OF_ROLE,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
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

const BUNDLE_OID: &str = "cb9ada31fbce34103a8b01acecc67bbb8cb0e96c1210bb83e40c5f34d8e6deb5";

fn head() -> Digest32 {
    hex::decode(BUNDLE_OID).unwrap().try_into().unwrap()
}

fn payload(statement: &[u8]) -> Value {
    let Value::Tag(18, inner) = cde::decode(statement).expect("cbor") else {
        panic!("not a tag-18 statement");
    };
    let a = inner.as_array().expect("array");
    cde::decode(a[2].as_bytes().expect("payload")).expect("payload cbor")
}

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

fn signer(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "accord-grants").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("accord-grants-{seed}"),
        Some(Arc::new(mldsa)),
        Some("accord-grants".into()),
    ))
}

async fn person(seed: u8, genesis: bool) -> Person {
    let s = signer(seed);
    let engine = if genesis {
        Engine::with_signer(s.clone(), "sqlite::memory:").await
    } else {
        Engine::with_signer_pre_genesis(s.clone(), "sqlite::memory:").await
    }
    .expect("engine");
    let (kid, iss) = signer_identity(&s).await.expect("identity");
    let key = composite_public_key(&s).await.expect("key");
    let rec: Draft = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
    }
}

fn verdict(what: &str, statement: &[u8], kd: &KeyRecordDirectory, act: Act) {
    let ctx = SelectContext {
        act: Some(act),
        identity: Some(vec!["user".into()]),
        ..SelectContext::default()
    };
    match verify_row_in_family_with(statement, kd, &VendoredFamilyModel, &ctx) {
        FamilyVerdict::Valid { .. } => {}
        FamilyVerdict::Waiting(m) => panic!("{what}: Verify says Waiting on {m:?}"),
        FamilyVerdict::Invalid(i) => panic!("{what}: Verify says Invalid: {i:?}"),
        FamilyVerdict::FamilyInvalid(f) => panic!("{what}: Verify says FamilyInvalid: {f:?}"),
    }
}

/// A pipeline's grant holds only the two attest tokens; any other is
/// `pipeline_grant_out_of_role`; a grant states at least one project.
#[test]
fn a_pipeline_grant_holds_only_its_role_and_names_a_project() {
    let pen = Pen {
        kid: [1u8; 32],
        iss: "urn:holder".into(),
    };
    let e = pipeline_grant(&pen, "urn:ci", &["infra:serve"], &["agent"], &head(), 1)
        .unwrap_err()
        .to_string();
    assert!(e.contains(PIPELINE_GRANT_OUT_OF_ROLE), "{e}");
    let e = pipeline_grant(&pen, "urn:ci", &["infra:attest"], &[], &head(), 1)
        .unwrap_err()
        .to_string();
    assert!(e.contains("projects"), "{e}");
    for ok in ["infra:attest", "infra:attest:provenance:build_manifest"] {
        pipeline_grant(&pen, "urn:ci", &[ok], &["agent"], &head(), 1).expect(ok);
    }
}

/// The grant and the owner's acceptance are well formed rows and state
/// exactly the members the Constitution rules (CC 3.1.2.1).
#[tokio::test(flavor = "multi_thread")]
async fn the_grant_and_its_acceptance_state_the_ruled_members() {
    let holder = person(0x41, false).await;
    let owner = person(0x42, false).await;
    let pipeline = person(0x43, false).await;
    let kd = {
        let mut kd = KeyRecordDirectory::new();
        for p in [&holder, &owner, &pipeline] {
            kd.insert(p.record.clone()).expect("record filed");
        }
        kd
    };
    let g = pipeline_grant(
        &holder.pen,
        &pipeline.pen.iss,
        &["infra:attest:provenance:build_manifest"],
        &["agent", "server"],
        &head(),
        10,
    )
    .unwrap();
    let grant = holder.engine.sign_draft(&g).await.unwrap();
    verdict("pipeline grant", &grant, &kd, Act::Group);
    let p = payload(&grant);
    assert!(
        p.get_text("author").is_none(),
        "a counted row has no author"
    );
    for m in [
        "dimension",
        "scope",
        "projects",
        "cohort_scope",
        "refs",
        "asserted_at",
    ] {
        assert!(p.get_text(m).is_some(), "grant states {m}");
    }
    assert_eq!(
        p.get_text("cohort_scope").and_then(Value::as_text),
        Some("federation"),
        "C23: the grant is placed at federation"
    );
    let grant_id = ciris_persist::federation::edition2::names::RowId::of_statement(&grant)
        .unwrap()
        .0;
    let a = grant_acceptance(&owner.pen, &pipeline.pen.iss, &grant_id, &[9u8; 32], 11).unwrap();
    let acc = owner.engine.sign_draft(&a).await.unwrap();
    verdict("grant acceptance", &acc, &kd, Act::Own);
    let p = payload(&acc);
    assert_eq!(
        p.get_text("cohort_scope").and_then(Value::as_text),
        Some("federation")
    );
    assert_eq!(
        p.get_text("author").and_then(Value::as_text),
        Some(owner.pen.iss.as_str())
    );
    assert!(p.get_text("group").is_none() && p.get_text("group_kind").is_none());
    // C22: the CWT sub is the grantee, the key the grant names
    let decoded = ciris_persist::ask::rows::decode_statement(&acc).unwrap();
    assert_eq!(decoded.sub, pipeline.pen.iss);
}

/// C22: the pipeline's own key never signs the acceptance of its grant.
#[test]
fn an_acceptance_signed_by_the_grantee_is_refused() {
    let pipeline = Pen {
        kid: [3u8; 32],
        iss: "urn:pipeline".into(),
    };
    let e = grant_acceptance(&pipeline, "urn:pipeline", &head(), &[9u8; 32], 1)
        .unwrap_err()
        .to_string();
    assert!(e.contains(ACCEPTANCE_BY_GRANTEE), "{e}");
}

/// On the real genesis, a grant voiced by a key that is no holder of the
/// bundle it names does not confer: the kernel's answer, or the door's.
#[tokio::test(flavor = "multi_thread")]
async fn a_grant_by_no_holder_confers_nothing() {
    let node = person(0x51, true).await;
    let pipeline = person(0x52, false).await;
    node.engine.submit_voice(&node.record).await.ok();
    let kid_hex = hex::encode(node.pen.kid);
    let d = node
        .engine
        .pipeline_grant_draft(
            &node.pen.iss,
            &kid_hex,
            &pipeline.pen.iss,
            &["infra:attest"],
            &["agent"],
        )
        .await
        .expect("draft names the bundle in force");
    let p = payload(&d.assemble(vec![0u8; 3373]));
    assert!(p.get_text("refs").is_some());
    let grant = node.engine.sign_draft(&d).await.unwrap();
    let _ = node.engine.submit_voice(&grant).await;
    let rid = hex::encode(
        ciris_persist::federation::edition2::names::RowId::of_statement(&grant)
            .unwrap()
            .0,
    );
    let r = node
        .engine
        .root_grant_confers(
            &rid,
            "infra:attest:provenance:build_manifest",
            Some("agent"),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(r, GrantRefusal::NotInForce { .. } | GrantRefusal::Root(_)),
        "{r}"
    );
    println!("refused as: {r}");
}

/// The statement's protected `row_type` and `family`.
fn row_type_family(statement: &[u8]) -> (String, String) {
    let Value::Tag(18, inner) = cde::decode(statement).expect("cbor") else {
        panic!("not a tag-18 statement");
    };
    let a = inner.as_array().expect("array");
    let p = cde::decode(a[0].as_bytes().expect("protected")).expect("protected cbor");
    (
        p.get_int(-70001)
            .and_then(Value::as_text)
            .unwrap()
            .to_owned(),
        p.get_int(-70002)
            .and_then(Value::as_text)
            .unwrap()
            .to_owned(),
    )
}

/// `payload` with `drop` removed, re-drafted by `pen` about `sub`.
fn redraft(statement: &[u8], pen: &Pen, sub: &str, drop: &[&str]) -> Draft {
    let Value::Map(m) = payload(statement) else {
        panic!("payload is a map")
    };
    let kept: Vec<(Value, Value)> = m
        .into_iter()
        .filter(|(k, _)| !k.as_text().is_some_and(|k| drop.contains(&k)))
        .collect();
    let (row_type, family) = row_type_family(statement);
    ciris_persist::federation::edition2::emit::draft_row(
        &pen.kid,
        &pen.iss,
        sub,
        &row_type,
        &family,
        &ciris_persist::federation::edition2::emit::sorted_map(kept),
    )
    .expect("redraft")
}

/// `statement`'s payload with its `author` the signer `pen`, re-drafted by
/// `pen` about `sub`.
fn redraft_authored(statement: &[u8], pen: &Pen, sub: &str) -> Draft {
    let Value::Map(m) = payload(statement) else {
        panic!("payload is a map")
    };
    let m: Vec<(Value, Value)> = m
        .into_iter()
        .map(|(k, v)| {
            if k.as_text() == Some("author") {
                (k, Value::Text(pen.iss.clone()))
            } else {
                (k, v)
            }
        })
        .collect();
    let (row_type, family) = row_type_family(statement);
    ciris_persist::federation::edition2::emit::draft_row(
        &pen.kid,
        &pen.iss,
        sub,
        &row_type,
        &family,
        &ciris_persist::federation::edition2::emit::sorted_map(m),
    )
    .expect("redraft")
}

/// The door refuses a grant with no `cohort_scope` (malformed, CC 2.1) and
/// admits a reply to a grant signed by the grantee or about another grantee
/// (CC 3.1.2.1: such a reply concludes nothing; it is not a refusal).
#[tokio::test(flavor = "multi_thread")]
async fn the_door_refuses_an_unplaced_grant_and_admits_a_reply_by_or_about_another() {
    let node = person(0x61, true).await;
    let holder = person(0x62, false).await;
    let owner = person(0x63, false).await;
    let pipeline = person(0x64, false).await;
    for p in [&holder, &owner, &pipeline] {
        let _ = node.engine.submit_voice(&p.record).await;
    }
    let g = pipeline_grant(
        &holder.pen,
        &pipeline.pen.iss,
        &["infra:attest"],
        &["agent"],
        &head(),
        10,
    )
    .unwrap();
    let grant = holder.engine.sign_draft(&g).await.unwrap();

    // a grant with no cohort_scope
    let bare = redraft(&grant, &holder.pen, &pipeline.pen.iss, &["cohort_scope"]);
    let bare = holder.engine.sign_draft(&bare).await.unwrap();
    let e = node
        .engine
        .submit_voice(&bare)
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("cohort_scope"), "{e}");

    // the grant itself is taken (held or kept)
    node.engine.submit_voice(&grant).await.expect("grant taken");
    let grant_id = ciris_persist::federation::edition2::names::RowId::of_statement(&grant)
        .unwrap()
        .0;

    // An acceptance outside CC 3.1.2.1 is a well formed row: the door admits
    // and stores it; it concludes nothing (the standing read is Verify's,
    // `tests/grant_standing.rs`).
    let ok = grant_acceptance(&owner.pen, &pipeline.pen.iss, &grant_id, &[9u8; 32], 11).unwrap();
    let ok = owner.engine.sign_draft(&ok).await.unwrap();
    // signed and authored by the grantee
    let by = redraft_authored(&ok, &pipeline.pen, &pipeline.pen.iss);
    let by = pipeline.engine.sign_draft(&by).await.unwrap();
    node.engine
        .submit_voice(&by)
        .await
        .expect("a grantee-signed reply is admitted");
    // about another grantee than the grant names
    let other = redraft(&ok, &owner.pen, &owner.pen.iss, &[]);
    let other = owner.engine.sign_draft(&other).await.unwrap();
    node.engine
        .submit_voice(&other)
        .await
        .expect("an other-grantee reply is admitted");
}
