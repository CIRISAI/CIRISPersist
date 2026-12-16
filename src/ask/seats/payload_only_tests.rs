//! A `self:delegates_to` row that names its room only in the payload
//! (`community_id`) and carries no `refs.head`, put through the statement
//! door of a real engine (sqlite). The room's selector finds a row by what
//! it names, so the question here is what the door does with such a row and,
//! where it keeps it, whether `selected_over_room` selects it.

use super::selected_over_room;
use crate::ask::produce::{found_room, Founder, Founding, GroupKind, Pen};
use crate::federation::edition2::emit::{
    draft_row, key_record_draft, sorted_map, DELEGATES_TO_FAMILY,
};
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::produce::{composite_public_key, signer_identity};
use crate::federation::types::attestation_type;
use crate::signing::LocalSigner;
use crate::Engine;
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

struct Who {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn who(seed_byte: u8) -> Who {
    let seed = [seed_byte; 32];
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "payload-only").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("payload-only-{seed_byte}"),
        Some(Arc::new(mldsa)),
        Some("payload-only".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), "sqlite::memory:")
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Who {
        engine,
        pen: Pen { kid, iss },
        record,
    }
}

fn conferral(
    by: &Pen,
    sub: &str,
    group: &str,
    at: u64,
) -> crate::federation::edition2::emit::Draft {
    let payload = sorted_map(vec![
        (t("dimension"), t("self:delegates_to:v1")),
        (t("asserted_at"), Value::Uint(at)),
        (t("scope"), Value::Array(vec![t("moderate")])),
        (t("cohort_scope"), t("community")),
        (t("community_id"), t(group)),
    ]);
    draft_row(
        &by.kid,
        &by.iss,
        sub,
        attestation_type::DELEGATES_TO,
        DELEGATES_TO_FAMILY,
        &payload,
    )
    .expect("draft")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_payload_only_conferral_is_selected_over_its_room_or_refused_at_the_door() {
    let seed = [0xE3u8; 32];
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "payload-only").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        "payload-only".into(),
        Some(Arc::new(mldsa)),
        Some("payload-only".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), "sqlite::memory:")
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let rec = engine.sign_draft(&rec).await.expect("sign record");
    engine
        .put_edition2_statement(&rec, None)
        .await
        .expect("the founder's key record");
    let pen = Pen {
        kid,
        iss: iss.clone(),
    };
    let founded = found_room(
        &pen,
        &Founding {
            kind: GroupKind::Community,
            name: "payload only",
            founders: &[Founder {
                key: iss.clone(),
                role: None,
            }],
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 3_000,
            nonce: &[7; 32],
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let founding = engine.sign_draft(&founded.draft).await.expect("sign");
    engine
        .put_edition2_statement(&founding, None)
        .await
        .expect("the founding");
    let room = RowId::of_statement(&founding).expect("row id");

    // The conferral, drafted by hand: the producer always writes a head; this
    // row states the room in `community_id` and no `refs` at all.
    let payload = sorted_map(vec![
        (t("dimension"), t("self:delegates_to:v1")),
        (t("asserted_at"), Value::Uint(4_000)),
        (t("scope"), Value::Array(vec![t("moderate")])),
        (t("cohort_scope"), t("community")),
        (t("community_id"), t(&founded.group)),
    ]);
    let draft = draft_row(
        &pen.kid,
        &pen.iss,
        &iss,
        attestation_type::DELEGATES_TO,
        DELEGATES_TO_FAMILY,
        &payload,
    )
    .expect("draft");
    let st = engine.sign_draft(&draft).await.expect("sign");
    let kept = engine.put_edition2_statement(&st, None).await;
    println!("the door's answer to a payload-only conferral: {kept:?}");
    let id = RowId::of_statement(&st).expect("row id");
    let dir = engine.federation_directory();
    let selected = selected_over_room(dir.as_ref(), &room)
        .await
        .expect("selected");
    assert!(
        kept.is_ok() && selected.contains(&id) && selected.contains(&room),
        "the door keeps a payload-only conferral and the room's selector finds it: {kept:?}"
    );

    // Who holds the duty: a stranger's row naming the room, and a row of the
    // founder's naming a stranger. First run: fail on purpose with what is
    // observed, then the answer that really comes is asserted in place.
    let x = who(0xE4).await;
    engine
        .put_edition2_statement(&x.record, None)
        .await
        .expect("X's key record");
    let by_x = x
        .engine
        .sign_draft(&conferral(&x.pen, &x.pen.iss, &founded.group, 4_100))
        .await
        .expect("sign");
    let by_x_kept = engine.put_edition2_statement(&by_x, None).await;
    let by_founder = engine
        .sign_draft(&conferral(&pen, &x.pen.iss, &founded.group, 4_200))
        .await
        .expect("sign");
    let by_founder_kept = engine.put_edition2_statement(&by_founder, None).await;
    assert!(
        by_x_kept.is_ok() && by_founder_kept.is_ok(),
        "both rows are held"
    );
    let holds = crate::ask::in_force::duty_holders(dir.as_ref(), &founded.group)
        .await
        .expect("duty holders");
    assert!(
        !holds.values().any(|h| h.contains(&x.pen.iss)),
        "a key a payload-only conferral names holds no duty by it, whoever signed it: {holds:?}"
    );
}

/// The same room with NO conferral of the founder's: a founding record signed
/// by one person with no `duty_holders` map gives the lone signer the
/// moderation duty (CC 4.5.4), and nobody holds the other duties.
#[tokio::test(flavor = "multi_thread")]
async fn a_founding_that_names_no_duty_holders_leaves_moderate_with_its_founder() {
    let f = who(0xE5).await;
    f.engine
        .put_edition2_statement(&f.record, None)
        .await
        .expect("the founder's key record");
    let founded = found_room(
        &f.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "no conferral",
            founders: &[Founder {
                key: f.pen.iss.clone(),
                role: None,
            }],
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 3_000,
            nonce: &[8; 32],
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let founding = f.engine.sign_draft(&founded.draft).await.expect("sign");
    f.engine
        .put_edition2_statement(&founding, None)
        .await
        .expect("the founding");
    let dir = f.engine.federation_directory();
    let holds = crate::ask::in_force::duty_holders(dir.as_ref(), &founded.group).await;
    let holds = holds.expect("duty holders");
    assert_eq!(
        holds.get("moderate"),
        Some(&std::collections::BTreeSet::from([f.pen.iss.clone()])),
        "a founding that names no duty holders leaves `moderate` with its founder: {holds:?}"
    );
    for duty in ["review", "slash", "takedown"] {
        assert!(
            holds
                .get(duty)
                .is_some_and(std::collections::BTreeSet::is_empty),
            "{duty} has no holder: {holds:?}"
        );
    }
}
