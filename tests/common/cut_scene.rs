//! What the tests of cut doors make their scenes of: nodes, both kinds of store, a person's note, a device that is added.
#![allow(dead_code)]

use super::door_cuts::*;
use super::erase_scene::*;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ceg_store::sim::SimFiles;
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::federation::edition2::emit::sorted_map;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

pub const M: &str = "ceg::memory:";

pub fn row(statement: &[u8]) -> RowId {
    RowId::of_statement(statement).expect("a row")
}

pub fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// The signer of [`person`] with this seed.
pub fn signer(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "kept-row").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("kept-row-{seed}"),
        Some(Arc::new(mldsa)),
        Some("kept-row".into()),
    ))
}

/// A person's node, on which the keys of these seeds are this device's.
pub fn node(seed: u8, own: &'static [u8]) -> Start {
    Box::new(move |address| {
        Box::pin(async move {
            let engine = person(seed, &address).await.engine;
            let mut keys = std::collections::BTreeSet::new();
            for s in own {
                keys.insert(signer(*s).federation_id().await);
            }
            engine.set_local_device_keys(keys).await.expect("the keys");
            engine
        })
    })
}

/// A disk with a store that lost facts, and says so at each open. Its content keys are among them: nothing is made in their place
/// until the host orders it. Its logs are there: a note alone in a folder is a store that lost all, statements too.
pub async fn without_keys() -> SimFiles {
    let files = new_disk();
    let place = Named::new(&files);
    let ceg = ciris_persist::store::ceg::CegBackend::open(place.0.clone()).await;
    drop(ceg.expect("a new store"));
    let mut disk = files.disk();
    let said = b"the log of facts has lost records\n".to_vec();
    disk.0.insert("facts-lost".into(), Arc::new(said));
    SimFiles::from_disk(disk, true).deletes_are_safe()
}

/// The same, and the host has ordered new keys.
pub async fn lost_disk() -> SimFiles {
    let files = without_keys().await;
    let place = Named::new(&files);
    let ceg = ciris_persist::store::ceg::CegBackend::open(place.0.clone()).await;
    let ceg = ceg.expect("it opens");
    let news = ceg.news();
    assert!(
        news.records_lost && !news.statements_lost && news.logs_lost.is_empty(),
        "records are lost, and no log: {news:?}"
    );
    let made = ceg.make_new_content_keys().await;
    assert_eq!(made.expect("made").len(), 2);
    SimFiles::from_disk(files.disk(), true).deletes_are_safe()
}

/// A store where all is well, and one that lost facts.
pub async fn both() -> [(&'static str, SimFiles); 2] {
    [("", new_disk()), (", records lost", lost_disk().await)]
}

/// All statements a node holds, in the order in which they came.
pub async fn held_by(e: &Engine) -> Vec<Vec<u8>> {
    let dir = e.federation_directory();
    let all = dir.edition2_statements_since(None, 1000).await;
    all.expect("the feed")
        .into_iter()
        .map(|s| s.bytes)
        .collect()
}

pub fn all_of(statements: &[Vec<u8>]) -> Door {
    puts(&statements.iter().collect::<Vec<_>>())
}

pub fn short(said: &impl std::fmt::Debug) -> String {
    format!("{said:?}").chars().take(160).collect()
}

/// The content keys of a node, made if it has none.
pub async fn kem_of(e: &Engine) -> (Vec<u8>, Vec<u8>) {
    let id = e.local_identity_aggregate(None, None).await.expect("keys");
    let of = |s: Option<String>| BASE64.decode(s.expect("a key")).expect("base64");
    (
        of(id.content_x25519_pubkey_b64),
        of(id.content_ml_kem_768_pubkey_b64),
    )
}

/// A person's note to themselves with a hidden text: without it, and as it is presented.
pub async fn note(p: &Person, text: &str, at: u64) -> (Vec<u8>, Vec<u8>) {
    use ciris_persist::federation::edition2::emit::{draft_row, family_of_dimension};
    use ciris_persist::federation::erasable;
    let dim = "chat:message:v1";
    let payload = sorted_map(vec![
        (t("dimension"), t(dim)),
        (t("author"), t(&p.pen.iss)),
        (t("asserted_at"), Value::Uint(at)),
        (t("cohort_scope"), t("self")),
        (t("body"), Value::Map(vec![(t("note"), t(text))])),
    ]);
    let family = family_of_dimension(dim).expect("a family");
    let (kid, iss) = (&p.pen.kid, &p.pen.iss);
    let clear = draft_row(kid, iss, iss, "scores", &family, &payload).expect("a draft");
    let blind = erasable::seal_draft(&clear, &["body.note"]).expect("sealed");
    let bare = p.engine.sign_draft(&blind.draft).await.expect("signed");
    let shown = erasable::with_disclosures(&bare, &blind.disclosures.disclosures);
    (bare, shown.expect("presented"))
}

/// The rows that add `device` under `person`, its content keys stated: the person's record, the device's, and two voices.
pub async fn added(
    p: &Person,
    device: &Person,
    at: u64,
    kem: Option<&(Vec<u8>, Vec<u8>)>,
) -> Vec<Vec<u8>> {
    let scratch = person(0xE0, M).await.engine;
    puts(&[&p.record])(&scratch).await;
    let kem = kem.map(|(x, k)| (&x[..], &k[..]));
    add_device_with(&scratch, p, device, at, true, None, kem).await;
    held_by(&scratch).await
}

/// The same node, whose host has not said yet which keys are this device's: no sweep runs at its start.
pub fn bare_node(seed: u8) -> Start {
    Box::new(move |address| Box::pin(async move { person(seed, &address).await.engine }))
}

/// Statements put below the door of the engine: they are held, and nothing that follows an admission is done. It is what a cut
/// right behind the first write leaves.
pub fn held_only(statements: &[Vec<u8>]) -> Door {
    let statements = statements.to_vec();
    Box::new(move |e| {
        let statements = statements.clone();
        Box::pin(async move {
            use ciris_persist::federation::edition2::ingest::{put_statement, INGEST_TIER};
            let dir = e.federation_directory();
            for st in &statements {
                let put = put_statement(dir.as_ref(), st, None, INGEST_TIER).await;
                put.expect("held");
            }
            String::new()
        })
    })
}
