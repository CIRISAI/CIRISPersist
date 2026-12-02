//! v62.0.3 (CC 2.6.1.10) — witnesses of the rule "blind members are minted
//! as disclosures and held on the bytes plane", on sqlite and on postgres
//! (`CIRIS_PERSIST_TEST_PG_URL`).
//!
//! One body runs on each backend: a public room's chat row with a blind
//! `body.note` is minted, Verify accepts it and opens its disclosure; the
//! node holds the statement without it; a member of the room is given the
//! disclosure and a stranger is not (the Kernel's placement, read through
//! `ask::audience::may_receive`), and a later presentation is kept from a
//! member and not from a stranger; a recant cuts nothing; the author's
//! withdrawal (admitted by the Kernel's `withdraws::admits`) tombstones it,
//! the fetch comes back empty, and the row, its statements and its id stay
//! and still verify; a re-offer or a later presentation does not bring the
//! bytes back; a clear note is refused at the door. A `self` row's
//! disclosure is sealed at rest and opens to its digest.

use std::sync::Arc;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::family::{
    select::Act, verify_row_in_family_with, FamilyVerdict, SelectContext, VendoredFamilyModel,
};
use ciris_verify_core::edition2::keys::KeyRecordDirectory;
use ed25519_dalek::SigningKey;

use crate::ask::disclosures::{present, Fetched, KeepOutcome};
use crate::ask::produce::{
    content_recant, content_row, content_withdraw, found_room, further_voice, ContentFacts,
    Founder, Founding, GroupKind, Pen, Retraction, RoomVoice,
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

    // A later presentation by a peer: kept (already held) from a member,
    // refused from a stranger.
    assert!(matches!(
        node.put_disclosures(&b.pen.iss, &row, &blind.disclosures)
            .await
            .expect("member presents"),
        KeepOutcome::Kept { ref held, .. } if held.len() == 1
    ));
    assert_eq!(
        node.put_disclosures(&x.pen.iss, &row, &blind.disclosures)
            .await
            .expect("stranger presents"),
        KeepOutcome::NotInAudience
    );

    // A recant cuts nothing.
    let retraction = |at| Retraction {
        target_statement: &bare,
        head: &head,
        voice: RoomVoice::Public,
        asserted_at_ms: at,
    };
    let rc = sign(
        a,
        &content_recant(&a.pen, &retraction(2500)).expect("recant"),
    )
    .await;
    node.put_edition2_statement(&rc, None)
        .await
        .expect("recant kept");
    assert_eq!(
        node.fetch_disclosures(&b.pen.iss, &row)
            .await
            .expect("fetch"),
        Fetched::Disclosed(blind.disclosures.clone()),
        "a recant does not cut the disclosures"
    );

    // The author's withdrawal cuts them: a bytes-plane tombstone per digest,
    // under a header naming the withdrawal. The row and its id stay and verify.
    let wd = sign(
        a,
        &content_withdraw(&a.pen, &retraction(3000)).expect("withdraw"),
    )
    .await;
    node.put_edition2_statement(&wd, None)
        .await
        .expect("withdrawal kept");
    let wd_row = crate::federation::edition2::names::RowId::of_statement(&wd).unwrap();
    assert_eq!(
        crate::ask::disclosures::admitted_withdrawal(dir.as_ref(), &row)
            .await
            .unwrap()
            .map(|(w, _)| w),
        Some(wd_row),
        "the Kernel admits the author's withdrawal"
    );
    let digest = blind.disclosures.digests()[0];
    let notice = dir
        .purge_tombstoned("blob", &hex::encode(digest))
        .await
        .unwrap()
        .expect("a tombstone stands for the digest");
    let header = dir.purge_execution(&notice).await;
    if let Ok(Some(h)) = header {
        assert_eq!(
            h.legal_basis,
            crate::federation::steward_purge::WITHDRAWAL_DESCENT_BASIS
        );
        assert!(
            h.notice_jcs.contains(&wd_row.hex()),
            "the header names the withdrawal"
        );
    }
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

    // A later presentation is not kept: the withdrawal is held.
    assert_eq!(
        node.put_disclosures(&b.pen.iss, &row, &blind.disclosures)
            .await
            .expect("member presents"),
        KeepOutcome::Withdrawn
    );
    node.put_edition2_statement(&st, None)
        .await
        .expect("re-offer admitted");
    assert_eq!(
        node.fetch_disclosures(&b.pen.iss, &row)
            .await
            .expect("fetch"),
        Fetched::Disclosed(erasable::DisclosureSet::default()),
        "a re-offer does not bring the bytes back"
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

/// C19: a `self` row's disclosure is sealed at rest under a content DEK
/// (its self-retention grant on the at-rest grant table), held at the
/// envelope's own address, and opens to its digest; the bytes plane holds no
/// plain copy. The author's withdrawal tombstones the digest and the
/// envelope, and the bytes are gone.
async fn sealed_body<D>(d: &D)
where
    D: crate::federation::blob_admit::BlobWriteStore,
{
    use crate::ask::disclosures::{
        cut_if_withdrawn, held_disclosures, keep_set, Cut, KeepOutcome, Presenter,
    };
    use ciris_verify_core::edition2::{identity_ref, row_ref, sign_row_statement};
    let key = ciris_crypto::composite::CompositeSigningKey::from_seeds(&[0x44; 32], &[0x11; 32]);
    let probe = sign_row_statement(
        &key,
        "urn:ietf:params:oauth:ckt:sha-256:x",
        "urn:ietf:params:oauth:ckt:sha-256:x",
        "scores",
        "device:label",
        &Value::Map(vec![(t("asserted_at"), Value::Uint(1))]),
        vec![],
    )
    .unwrap();
    let me = identity_ref(&crate::ask::rows::decode_statement(&probe).unwrap().kid);
    let note = "a note about the self";
    let payload = Value::Map(vec![
        (t("asserted_at"), Value::Uint(5_000)),
        (t("author"), t(&me)),
        (t("cohort_scope"), t("self")),
        (t("body"), Value::Map(vec![(t("note"), t(note))])),
    ]);
    let (sealed, set) = erasable::seal(&payload, &["body.note"]).unwrap();
    let st = sign_row_statement(&key, &me, &me, "scores", "chat:general", &sealed, vec![]).unwrap();
    let a = crate::ask::rows::decode_statement(&st).unwrap();
    let row = a.row_id;
    d.put_edition2_statement(&a).await.unwrap();

    let out = keep_set(d, &row, &set, Presenter::Local).await.unwrap();
    assert!(
        matches!(out, KeepOutcome::Kept { sealed: true, ref stored, .. } if stored.len() == 1),
        "{out:?}"
    );
    let digest = set.digests()[0];
    assert!(
        !d.has_blob(&digest).await.unwrap(),
        "no plain copy at the digest"
    );
    let address = d
        .disclosure_seal_of(&digest)
        .await
        .unwrap()
        .expect("sealed envelope recorded");
    let Some(crate::federation::BlobBody::Inline(env)) = d.get_blob(&address).await.unwrap() else {
        panic!("the envelope is held");
    };
    assert!(
        !env.windows(note.len()).any(|w| w == note.as_bytes()),
        "the envelope carries no plain note"
    );
    let held = held_disclosures(d, &sealed).await.unwrap();
    assert_eq!(held, set, "it opens to its digest");

    // C27: served to no peer, the row's own self included, even one the
    // Kernel places in the row's audience: being a holder is not being a
    // reader until the recipients' content grants exist.
    let in_audience = crate::ask::audience::may_receive(d, &row, &me)
        .await
        .unwrap();
    assert_eq!(
        in_audience,
        crate::ask::audience::MayReceive::Yes,
        "the peer is in the row's audience"
    );
    assert_eq!(
        crate::ask::disclosures::fetch(d, &me, &row).await.unwrap(),
        crate::ask::disclosures::Fetched::NotHeld
    );

    // C26: a community row's disclosures are cut for an admitted notice.
    let c_payload = Value::Map(vec![
        (t("asserted_at"), Value::Uint(5_500)),
        (t("author"), t(&me)),
        (t("cohort_scope"), t("community")),
        (
            t("body"),
            Value::Map(vec![(t("note"), t("a community note"))]),
        ),
    ]);
    let (c_sealed, c_set) = erasable::seal(&c_payload, &["body.note"]).unwrap();
    let c_st =
        sign_row_statement(&key, &me, &me, "scores", "chat:general", &c_sealed, vec![]).unwrap();
    let c_row = crate::ask::rows::decode_statement(&c_st).unwrap().row_id;
    d.put_edition2_statement(&crate::ask::rows::decode_statement(&c_st).unwrap())
        .await
        .unwrap();
    assert!(matches!(
        keep_set(d, &c_row, &c_set, Presenter::Local).await.unwrap(),
        KeepOutcome::Kept { sealed: false, .. }
    ));
    let notice_id = "ab".repeat(32);
    let cut = crate::ask::disclosures::cut_disclosures_for(
        d,
        &c_row,
        &crate::ask::disclosures::CutAct::Notice {
            notice_id: &notice_id,
            legal_basis: "community_standards",
            claimant: &me,
        },
        "node",
        chrono::Utc::now(),
    )
    .await
    .unwrap();
    assert!(
        matches!(cut, Cut::Tombstoned { ref by, deleted: 1, .. } if *by == notice_id),
        "{cut:?}"
    );
    assert!(held_disclosures(d, &c_sealed).await.unwrap().is_empty());
    assert!(d
        .purge_tombstoned("blob", &hex::encode(c_set.digests()[0]))
        .await
        .unwrap()
        .is_some());

    // The author's withdrawal.
    let w = Value::Map(vec![
        (t("asserted_at"), Value::Uint(6_000)),
        (t("author"), t(&me)),
        (t("refs"), Value::Map(vec![(t("target"), row_ref(&row.0))])),
    ]);
    let ws = sign_row_statement(&key, &me, &me, "withdraws", "chat:general", &w, vec![]).unwrap();
    d.put_edition2_statement(&crate::ask::rows::decode_statement(&ws).unwrap())
        .await
        .unwrap();
    let cut = cut_if_withdrawn(d, &row, "node", chrono::Utc::now())
        .await
        .unwrap();
    assert!(
        matches!(cut, Cut::Tombstoned { deleted: 1, ref digests, .. } if digests == &vec![digest]),
        "{cut:?}"
    );
    assert!(held_disclosures(d, &sealed).await.unwrap().is_empty());
    assert!(d.get_blob(&address).await.unwrap().is_none());
    for x in [digest, address] {
        assert!(d
            .purge_tombstoned("blob", &hex::encode(x))
            .await
            .unwrap()
            .is_some());
    }
    assert_eq!(
        keep_set(d, &row, &set, Presenter::Local).await.unwrap(),
        KeepOutcome::Withdrawn
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn i2610_sqlite_a_self_rows_disclosure_is_sealed_at_rest() {
    let p = person(0x94).await;
    sealed_body(p.engine.sqlite_backend().expect("sqlite").as_ref()).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn i2610_postgres_a_self_rows_disclosure_is_sealed_at_rest() {
    let Some(dsn) = crate::test_pg::isolated_dsn() else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let node = Engine::with_signer_pre_genesis(signer_of(0x95), &dsn)
        .await
        .expect("pg engine");
    sealed_body(node.postgres_backend().expect("postgres").as_ref()).await;
}
