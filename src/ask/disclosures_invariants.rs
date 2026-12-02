//! v62.0.3 (CC 2.6.1.10) — witnesses of the rule "blind members are minted
//! as disclosures and held on the bytes plane", on sqlite and on postgres
//! (`CIRIS_PERSIST_TEST_PG_URL`).
//!
//! One body runs on each backend: a public room's chat row with a blind
//! `body.note` is minted, Verify accepts it and opens its disclosure; the
//! node holds the statement without it; a member of the room is given the
//! disclosure and a stranger is not (the Kernel's placement, read through
//! `ask::audience::may_receive`); erasure tombstones it, the fetch comes back
//! empty, and the row, its statements and its id stay and still verify; a
//! re-offer does not bring the bytes back; a clear note is refused at the
//! door.

use std::sync::Arc;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::family::{
    select::Act, verify_row_in_family_with, FamilyVerdict, SelectContext, VendoredFamilyModel,
};
use ciris_verify_core::edition2::keys::KeyRecordDirectory;
use ed25519_dalek::SigningKey;

use crate::ask::disclosures::{present, Erased, ErasureRoute, Fetched};
use crate::ask::produce::{
    content_row, found_room, further_voice, ContentFacts, Founder, Founding, GroupKind, Pen,
    RoomVoice,
};
use crate::federation::edition2::emit::{key_record_draft, Draft};
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::produce::{composite_public_key, signer_identity};
use crate::federation::erasable::{self, seal_draft, split};
use crate::signing::LocalSigner;
use crate::Engine;

struct Person {
    signer: Arc<LocalSigner>,
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

fn signer_of(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "blind-disclosures").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("blind-disclosures-{seed}"),
        Some(Arc::new(mldsa)),
        Some("blind-disclosures".into()),
    ))
}

async fn person(seed: u8) -> Person {
    let signer = signer_of(seed);
    let engine = Engine::with_signer_pre_genesis(signer.clone(), "sqlite::memory:")
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        signer,
        engine,
        pen: Pen { kid, iss },
        record,
    }
}

async fn sign(p: &Person, d: &Draft) -> Vec<u8> {
    p.engine.sign_draft(d).await.expect("sign draft")
}

/// Verify's verdict over `statement`: the row id and the members it opened.
fn verdict(statement: &[u8], kd: &KeyRecordDirectory) -> ([u8; 32], Vec<(Option<String>, Value)>) {
    let (_, payload) =
        crate::federation::edition2::liveness::statement_parts(statement).expect("parts");
    let ctx = SelectContext {
        act: Some(if payload.get_text("author").is_some() {
            Act::Own
        } else {
            Act::Group
        }),
        ..SelectContext::default()
    };
    match verify_row_in_family_with(statement, kd, &VendoredFamilyModel, &ctx) {
        FamilyVerdict::Valid { row, .. } => (
            row.row_id,
            row.disclosures
                .into_iter()
                .map(|d| (d.key, d.value))
                .collect(),
        ),
        other => panic!("Verify did not read Valid: {other:?}"),
    }
}

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// The one body, on `node` (an engine over the backend under test).
async fn run(node: &Engine, a: &Person, b: &Person, x: &Person) {
    let mut kd = KeyRecordDirectory::new();
    for p in [a, b, x] {
        kd.insert(p.record.clone()).expect("record filed");
        node.put_edition2_statement(&p.record, None)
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
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "notes",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &[9; 32],
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fa = sign(a, &founded.draft).await;
    let fb = sign(b, &further_voice(&fa, &b.pen).expect("voice")).await;
    let (head, _) = verdict(&fa, &kd);
    node.put_edition2_statement(&fa, None)
        .await
        .expect("founding a");
    node.put_edition2_statement(&fb, None)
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
        asserted_at_ms: 2000,
    };
    let note = "a free-text note about the member";
    let body = Value::Map(vec![(t("note"), t(note)), (t("text"), t("hello"))]);
    let clear = content_row(&a.pen, "chat:message:v1", &body, &facts).expect("content row");

    // A clear note is refused at the door.
    let clear_st = sign(a, &clear).await;
    let refused = node
        .put_edition2_statement(&clear_st, None)
        .await
        .expect_err("a clear note is refused");
    assert!(
        format!("{refused:?} {refused}").contains("blind_member_sealed"),
        "refused as blind_member_sealed: {refused:?}"
    );

    // Minted blind: Verify accepts it and opens the note.
    let blind = seal_draft(&clear, &["body.note"]).expect("sealed");
    assert_eq!(blind.disclosures.disclosures.len(), 1);
    let bare = sign(a, &blind.draft).await;
    let st = erasable::with_disclosures(&bare, &blind.disclosures.disclosures).expect("present");
    let (row_id, opened) = verdict(&st, &kd);
    assert_eq!(opened, vec![(Some("note".to_owned()), t(note))]);
    // Withheld, the same row verifies under the same id.
    assert_eq!(verdict(&bare, &kd).0, row_id);
    let row = RowId(row_id);
    node.put_edition2_statement(&st, None).await.expect("kept");

    // Held without the disclosure.
    let dir = node.federation_directory();
    let voices = dir.edition2_voices(&row).await.expect("voices");
    assert_eq!(voices.len(), 1);
    assert_eq!(voices[0], bare, "the held statement is the bare statement");
    let (_, none) = split(&voices[0]).expect("statement");
    assert!(none.is_empty(), "the held statement carries no sd_claims");
    let served = dir
        .edition2_statement(&crate::federation::edition2::receipts::statement_id_of(&st).unwrap())
        .await
        .expect("served")
        .expect("held");
    assert_eq!(
        served, bare,
        "what is served to peers carries no disclosure"
    );

    // A member of the room is given it; a stranger is not.
    let Fetched::Disclosed(got) = node
        .fetch_disclosures(&b.pen.iss, &row)
        .await
        .expect("fetch")
    else {
        panic!("a member is given the disclosures");
    };
    assert_eq!(got, blind.disclosures);
    assert_eq!(
        node.fetch_disclosures(&x.pen.iss, &row)
            .await
            .expect("fetch"),
        Fetched::No,
        "a stranger is not"
    );
    let presented = present(&voices[0], &got).expect("presented");
    assert_eq!(verdict(&presented, &kd), (row_id, opened.clone()));

    // Erased: a bytes-plane tombstone. The row and its id stay and verify.
    let erased = node
        .erase_disclosures(&row, ErasureRoute::SubjectRequest, &a.pen.iss)
        .await
        .expect("erase");
    let Erased::Tombstoned {
        digests, deleted, ..
    } = erased
    else {
        panic!("tombstoned: {erased:?}");
    };
    assert_eq!(digests, blind.disclosures.digests());
    assert_eq!(deleted, 1);
    assert_eq!(
        node.fetch_disclosures(&b.pen.iss, &row)
            .await
            .expect("fetch"),
        Fetched::Disclosed(erasable::DisclosureSet::default()),
        "the fetch is gone"
    );
    let after = dir.edition2_voices(&row).await.expect("voices");
    assert_eq!(after, voices, "no signed byte changed");
    let (id_after, none_opened) = verdict(&after[0], &kd);
    assert_eq!(id_after, row_id, "the row id never changes");
    assert!(none_opened.is_empty());
    assert!(matches!(
        crate::ask::rows::load_row(dir.as_ref(), &row)
            .await
            .unwrap(),
        crate::ask::rows::Loaded::Row(_)
    ));

    // A re-offer with the disclosure does not bring the bytes back.
    node.put_edition2_statement(&st, None)
        .await
        .expect("re-offer admitted");
    assert_eq!(
        node.fetch_disclosures(&b.pen.iss, &row)
            .await
            .expect("fetch"),
        Fetched::Disclosed(erasable::DisclosureSet::default()),
        "a tombstoned disclosure is refused at the write"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn i2610_sqlite_a_blind_note_is_held_fetched_by_audience_and_erased() {
    let (a, b, x) = (person(0x91).await, person(0x92).await, person(0x93).await);
    run(&a.engine, &a, &b, &x).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn i2610_postgres_a_blind_note_is_held_fetched_by_audience_and_erased() {
    let Some(dsn) = crate::test_pg::isolated_dsn() else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let (a, b, x) = (person(0x91).await, person(0x92).await, person(0x93).await);
    let node = Engine::with_signer_pre_genesis(a.signer.clone(), &dsn)
        .await
        .expect("pg engine");
    run(&node, &a, &b, &x).await;
}

/// The producers that take a note mint it blind: a revocation's note and a
/// removal's free-text reason ride as a disclosure Verify opens; a code
/// stays in clear and mints nothing.
#[test]
fn i2610_producers_mint_a_note_blind() {
    use crate::federation::edition2::group::{membership_payload, MembershipRecord};
    use crate::federation::types::CommunityMembershipRevocation;
    let at = chrono::DateTime::from_timestamp_millis(5_000).unwrap();
    let open = |p: &Value, set: &erasable::DisclosureSet| {
        let claims: Vec<Value> = set
            .disclosures
            .iter()
            .map(|d| Value::Bytes(d.clone()))
            .collect();
        ciris_verify_core::edition2::disclosure::open(p, &claims).expect("opens")
    };
    let (p, set) = crate::federation::edition2::typed::revocation_payload(
        "urn:ietf:params:oauth:ckt:sha-256:a",
        "key",
        "compromise",
        at,
        at,
        None,
        Some("why it was revoked"),
        None,
        5_000,
    )
    .expect("revocation");
    assert!(p
        .get_text("body")
        .is_some_and(|b| b.get_text("note").is_none()));
    let o = open(&p, &set);
    assert_eq!(o.len(), 1);
    assert_eq!(o[0].value, t("why it was revoked"));

    let removal = |reason: &str| {
        MembershipRecord::CommunityRemoval(CommunityMembershipRevocation {
            community_key_id: "c".into(),
            removed_identity_key_id: "m".into(),
            removed_at: at,
            effective_at: at,
            reason: Some(reason.into()),
            witness_set: vec![],
            persist_row_hash: String::new(),
        })
    };
    let (p, set) = membership_payload(&removal("left without notice"), None).expect("removal");
    assert_eq!(open(&p, &set)[0].value, t("left without notice"));
    let (p, set) = membership_payload(&removal("3"), None).expect("coded");
    assert!(set.is_empty());
    assert_eq!(p.get_text("reason"), Some(&Value::Uint(3)));
}
