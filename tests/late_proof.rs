//! A statement admitted BEFORE the row that proves its signer has its
//! after-admission steps run again when that row lands (`Engine`'s
//! awaiting-proof queue). Both backends; postgres runs on a database of its
//! own when `CIRIS_PERSIST_TEST_PG_URL` is set.
//!
//! - w1: a row with presented disclosures signed by a device whose key record
//!   is not yet held keeps nothing; the device's record lands and the
//!   disclosures are kept, the statement never re-sent (through the local
//!   door and through the replicated one, with a peer in the audience);
//! - w2: a content grant signed by such a device projects its slot when the
//!   record lands;
//! - w3: a statement no landed row can prove stays queued, and unrelated
//!   key records and occurrences of the same issuer do not run its steps;
//! - w4: the queue is bounded; the OLDEST waiting statement is let go;
//! - w5: the person's record landing last re-runs the occurrence that adds a
//!   device, then the device's own rows;
//! - w6: one signing key holds at most 64 places.
//!
//! Every count asserted is the engine's own (`awaiting_proof_*`), so the
//! tests may run in parallel threads.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    further_voice, key_grant, key_record, occurrence, BindingScope, GrantAt, GrantAxis, GrantTo,
    KeyRecord, Occurrence, OccurrenceKind, Pen,
};
use ciris_persist::ask::rows::{load_row, Loaded};
use ciris_persist::federation::edition2::emit::{
    draft_row, family_of_dimension, key_record_draft, key_record_end, key_record_payload,
    refs_target, sorted_map, with_member, Draft,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::federation::erasable::{seal_draft, with_disclosures, DisclosureSet};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;
use sha2::Digest as _;
use std::sync::Arc;

const ALG: &str = "x25519_mlkem768_aes256_gcm_hkdf_sha256";

fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
    key: ciris_crypto::composite::CompositePublicKey,
}

async fn person(dsn: &str) -> Person {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "late-proof").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("late-proof-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("late-proof".into()),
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
        key,
    }
}

async fn put(e: &Engine, st: &[u8]) -> RowId {
    e.put_edition2_statement(st, None).await.expect("held");
    RowId::of_statement(st).expect("row id")
}

/// Which door a statement with presented disclosures comes through.
#[derive(Clone, Copy, Debug)]
enum Door {
    Local,
    /// The replicated door, from this peer (a key in the row's audience).
    Peer,
}

async fn put_via(e: &Engine, st: &[u8], door: Door, peer: &str) {
    match door {
        Door::Local => {
            put(e, st).await;
        }
        Door::Peer => {
            let id = RowId::of_statement(st).expect("row id");
            e.apply_replicated_statement_from(st, &id.0, &peer.to_owned())
                .await
                .expect("held");
        }
    }
}

/// `dev`'s own record as a key of `p` (held back by the caller) and the
/// occurrence that adds it: `[p's voice, dev's voice]`. The record is dated
/// before the occurrence.
async fn device_parts(p: &Person, dev: &Person) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let rec = key_record(&KeyRecord {
        key: &dev.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&p.pen.iss),
    })
    .expect("device record draft");
    let dev_record = dev.engine.sign_draft(&rec).await.expect("device signs");
    let head = RowId::of_statement(&p.record).unwrap();
    let occ = occurrence(
        &p.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &dev.pen.iss,
            device_class: "phone",
            asserted_at_ms: 2_000,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head.0,
            further_heads: &[],
            cites: &[],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("device add");
    let by_p = p.engine.sign_draft(&occ).await.expect("person signs");
    let by_d = dev
        .engine
        .sign_draft(&further_voice(&by_p, &dev.pen).expect("voice"))
        .await
        .expect("device signs");
    (dev_record, by_p, by_d)
}

/// A `self` row of `owner`'s, signed by `by` (a device of the owner, or a
/// stranger claiming the owner's `iss`), with one blind note presented.
async fn note(by: &Person, owner: &Pen, text: &str, at: u64) -> (Vec<u8>, DisclosureSet) {
    let dim = "chat:message:v1";
    let payload = sorted_map(vec![
        (t("dimension"), t(dim)),
        (t("author"), t(&owner.iss)),
        (t("asserted_at"), Value::Uint(at)),
        (t("cohort_scope"), t("self")),
        (t("body"), Value::Map(vec![(t("note"), t(text))])),
    ]);
    let clear = draft_row(
        &by.pen.kid,
        &owner.iss,
        &owner.iss,
        "scores",
        &family_of_dimension(dim).expect("family"),
        &payload,
    )
    .expect("draft");
    let b = seal_draft(&clear, &["body.note"]).expect("sealed");
    let bare = by.engine.sign_draft(&b.draft).await.expect("signs");
    let st = with_disclosures(&bare, &b.disclosures.disclosures).expect("present");
    (st, b.disclosures)
}

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// Is the first disclosure of `set` kept (sealed) on `e`?
async fn kept(e: &Engine, set: &DisclosureSet) -> bool {
    e.federation_directory()
        .disclosure_seal_of(&set.digests()[0])
        .await
        .expect("seal read")
        .is_some()
}

async fn is_read(e: &Engine, st: &[u8]) -> bool {
    let id = RowId::of_statement(st).expect("row id");
    matches!(
        load_row(e.federation_directory().as_ref(), &id).await,
        Ok(Loaded::Row(_))
    )
}

// ---------------------------------------------------------------------- w1

async fn w1(dsn: &str, door: Door) {
    let p = person(dsn).await;
    let dev = person(dsn).await;
    let node = &p.engine;
    put(node, &p.record).await;
    let (dev_record, by_p, by_d) = device_parts(&p, &dev).await;
    // P's record and the occurrence in P's voice are held; the device's own
    // record is not.
    put(node, &by_p).await;
    put(node, &by_d).await;
    let (st, set) = note(&dev, &p.pen, "a note the device wrote", 5_000).await;
    let before = node.awaiting_proof_reruns();
    put_via(node, &st, door, &p.pen.iss).await;
    assert!(
        !is_read(node, &st).await,
        "{door:?}: the row is not read yet"
    );
    assert!(
        !kept(node, &set).await,
        "{door:?}: nothing kept while the signer is unproven"
    );
    assert!(
        node.awaiting_proof_len() >= 1,
        "{door:?}: the statement waits for its proof"
    );

    // The proof lands; the statement is not sent again.
    put(node, &dev_record).await;
    assert!(
        is_read(node, &st).await,
        "{door:?}: the row reads once its signer is proven"
    );
    assert!(
        kept(node, &set).await,
        "{door:?}: the disclosures are kept when the proof lands"
    );
    assert!(
        node.awaiting_proof_reruns() > before,
        "{door:?}: the re-run is counted"
    );
}

// ---------------------------------------------------------------------- w2

async fn w2(dsn: &str) {
    use ciris_persist::federation::BlobStorage;
    let p = person(dsn).await;
    let dev = person(dsn).await;
    let node = &p.engine;
    put(node, &p.record).await;
    let (dev_record, by_p, by_d) = device_parts(&p, &dev).await;
    let occ_row = put(node, &by_p).await;
    put(node, &by_d).await;
    // The blob's writer is P (its own row sealed it).
    let sha = [77u8; 32];
    let row = RowId::of_statement(&p.record).expect("row id");
    let mut h = sha2::Sha256::new();
    h.update(sha);
    h.update(row.hex().as_bytes());
    let digest: [u8; 32] = h.finalize().into();
    node.federation_directory()
        .put_disclosure_seal(&digest, &sha, &row.hex(), "self-wrap", "self")
        .await
        .expect("seal");
    // The device's grant to P, citing the occurrence that seats the device,
    // arrives BEFORE the device's record.
    let to = GrantTo {
        voice: &p.pen.iss,
        key: &p.pen.iss,
        roster: &[occ_row],
    };
    let d = key_grant(
        &dev.pen,
        &to,
        &GrantAxis::Content {
            at_rest_sha256: sha,
            owner: &p.pen.iss,
        },
        &GrantAt::SelfScope,
        ALG,
        b"wrapped late",
        3_000,
    )
    .expect("grant draft");
    let st = dev.engine.sign_draft(&d).await.expect("signs");
    put(node, &st).await;
    let slot = |e: &Engine| {
        let e = e.clone();
        let key = p.pen.iss.clone();
        async move {
            if let Some(b) = e.sqlite_backend() {
                return b.get_at_rest_grant(&sha, &key).await.expect("slot");
            }
            #[cfg(feature = "ceg")]
            if let ciris_persist::BackendDispatch::Ceg(b) = e.backend() {
                return b.get_at_rest_grant(&sha, &key).await.expect("slot");
            }
            #[cfg(feature = "postgres")]
            {
                if let Some(b) = e.postgres_backend() {
                    return b.get_at_rest_grant(&sha, &key).await.expect("slot");
                }
            }
            panic!("no backend");
        }
    };
    assert_eq!(
        slot(node).await,
        None,
        "the grant of an unproven signer takes no slot"
    );
    put(node, &dev_record).await;
    assert_eq!(
        slot(node).await,
        Some((ALG.into(), "wrapped late".into())),
        "the slot is projected when the device's record lands"
    );
}

// ---------------------------------------------------------------------- w3

async fn w3(dsn: &str) {
    let p = person(dsn).await;
    let stranger = person(dsn).await;
    let node = &p.engine;
    put(node, &p.record).await;
    // A stranger's key under P's `iss`: never provable.
    let (st, set) = note(&stranger, &p.pen, "a forged note", 5_000).await;
    let admitted = node.put_edition2_statement(&st, None).await.is_ok();
    // A device of P whose record is not held, signing under P's `iss`.
    let other = person(dsn).await;
    let (other_st, other_set) = note(&other, &p.pen, "a device note", 5_100).await;
    put(node, &other_st).await;
    let waiting = node.awaiting_proof_len();
    let before = node.awaiting_proof_reruns();
    // Unrelated landings: the stranger's own record, a renewal-shaped record
    // of P's, and a new device of P with its occurrence.
    put(node, &stranger.record).await;
    let dev = person(dsn).await;
    let (dev_record, by_p, by_d) = device_parts(&p, &dev).await;
    put(node, &dev_record).await;
    put(node, &by_p).await;
    put(node, &by_d).await;
    // A stranger's PROVEN own occurrence that names P's key as its
    // occurrence key proves P's key for nobody under P's `iss`: the entries
    // signed by other keys are not re-run.
    let (_, by_stranger, _) = device_parts(&stranger, &p).await;
    put(node, &by_stranger).await;
    assert!(
        !kept(node, &other_set).await && !is_read(node, &other_st).await,
        "an entry signed by another key is not re-run by that occurrence"
    );
    assert!(!is_read(node, &st).await, "the forged row is never read");
    assert!(!kept(node, &set).await, "nothing of it is kept");
    assert_eq!(
        node.awaiting_proof_reruns(),
        before,
        "no step of the forged statement ran again (admitted: {admitted})"
    );
    assert_eq!(
        node.awaiting_proof_len(),
        waiting,
        "both stay queued, and nothing else waits"
    );
}

// ---------------------------------------------------------------------- w4

async fn w4(dsn: &str) {
    let p = person(dsn).await;
    let dev = person(dsn).await;
    let node = &p.engine;
    put(node, &p.record).await;
    let (dev_record, by_p, by_d) = device_parts(&p, &dev).await;
    put(node, &by_p).await;
    assert_eq!(node.awaiting_proof_len(), 0, "PRECONDITION: nothing waits");
    let mut notes = Vec::new();
    for (i, at) in [5_000u64, 5_001, 5_002].into_iter().enumerate() {
        let (st, set) = note(&dev, &p.pen, &format!("note {i}"), at).await;
        put(node, &st).await;
        notes.push((st, set));
    }
    // The device's voice of its occurrence is the newest of four.
    put(node, &by_d).await;
    assert_eq!(node.awaiting_proof_len(), 4);
    // Lowering the bound lets the OLDEST go.
    let dropped = node.awaiting_proof_drops();
    node.set_awaiting_proof_bounds(2, 32 << 20);
    assert_eq!(node.awaiting_proof_len(), 2, "the queue holds two");
    assert_eq!(
        node.awaiting_proof_drops(),
        dropped + 2,
        "the two it let go are counted"
    );
    put(node, &dev_record).await;
    assert!(
        !kept(node, &notes[0].1).await && !kept(node, &notes[1].1).await,
        "the OLDEST were let go: their steps never run"
    );
    assert!(is_read(node, &notes[2].0).await);
    assert!(
        kept(node, &notes[2].1).await,
        "the newest ran when the proof landed"
    );
    assert_eq!(node.awaiting_proof_len(), 0, "the queue is empty again");

    // A put past the bound lets the oldest go as well.
    let stranger = person(dsn).await;
    let dropped = node.awaiting_proof_drops();
    for (i, at) in [6_000u64, 6_001, 6_002].into_iter().enumerate() {
        let (st, _) = note(&stranger, &p.pen, &format!("forged {i}"), at).await;
        let _ = node.put_edition2_statement(&st, None).await;
    }
    assert_eq!(node.awaiting_proof_len(), 2, "the bound holds on a put");
    assert_eq!(node.awaiting_proof_drops(), dropped + 1);
}

// ---------------------------------------------------------------------- w5

/// The PERSON's record lands last: the occurrence adding D waits (signed by
/// P), D's row under P's `iss` waits (signed by D); D's record is held.
async fn w5(dsn: &str) {
    let p = person(dsn).await;
    let dev = person(dsn).await;
    let node = &p.engine;
    let (dev_record, by_p, by_d) = device_parts(&p, &dev).await;
    put(node, &dev_record).await;
    put(node, &by_p).await;
    let (st, set) = note(
        &dev,
        &p.pen,
        "a note under a person not yet recorded",
        5_000,
    )
    .await;
    put(node, &st).await;
    put(node, &by_d).await;
    assert!(!is_read(node, &st).await, "the row is not read yet");
    assert!(!kept(node, &set).await);
    assert!(node.awaiting_proof_len() >= 2, "the add and the row wait");
    let before = node.awaiting_proof_reruns();
    put(node, &p.record).await;
    assert!(
        is_read(node, &st).await,
        "the chain proved the device's row"
    );
    assert!(
        kept(node, &set).await,
        "the occurrence was re-run, proved D, and D's row was re-run"
    );
    assert!(
        node.awaiting_proof_reruns() >= before + 2,
        "the occurrence and the row were re-run"
    );
    assert_eq!(node.awaiting_proof_len(), 0);
}

// ---------------------------------------------------------------------- w6

/// One unproven key cannot hold more than 64 places.
async fn w6(dsn: &str) {
    let p = person(dsn).await;
    let dev = person(dsn).await;
    let node = &p.engine;
    put(node, &p.record).await;
    let dropped = node.awaiting_proof_drops();
    for i in 0..70u64 {
        let (st, _) = note(&dev, &p.pen, &format!("n{i}"), 5_000 + i).await;
        put(node, &st).await;
    }
    assert_eq!(node.awaiting_proof_len(), 64, "70 statements, 64 places");
    assert_eq!(node.awaiting_proof_drops(), dropped + 6);
}

// ---------------------------------------------------------------------- w7

/// `new`'s rotation record under `issuer`'s genesis `iss`, naming the
/// predecessor's record row: the new key's OWN statement of it.
async fn rotation_record(new: &Person, issuer: &Pen, prev_record: &RowId, at: u64) -> Vec<u8> {
    let payload = key_record_payload(
        &new.key,
        &["user"],
        &issuer.iss,
        at,
        key_record_end(&["user"], at, None),
        None,
    )
    .expect("record payload");
    let payload = with_member(payload, "refs", refs_target(&prev_record.0)).expect("refs");
    let d = draft_row(
        &new.pen.kid,
        &issuer.iss,
        &new.pen.iss,
        "scores",
        "key:record",
        &payload,
    )
    .expect("rotation draft");
    new.engine.sign_draft(&d).await.expect("new key signs")
}

/// The predecessor's statement over the same row, under the same `iss`.
async fn predecessor_voice(own: &[u8], prev: &Person, issuer: &Pen) -> Vec<u8> {
    let pen = Pen {
        kid: prev.pen.kid,
        iss: issuer.iss.clone(),
    };
    prev.engine
        .sign_draft(&further_voice(own, &pen).expect("voice"))
        .await
        .expect("predecessor signs")
}

/// Order A: a note signed by the rotated key K2 waits; the predecessor's
/// (K0's) statement over K2's rotation record lands LAST.
async fn w7a(dsn: &str) {
    let p = person(dsn).await;
    let k2 = person(dsn).await;
    let node = &p.engine;
    put(node, &p.record).await;
    let k0_row = RowId::of_statement(&p.record).expect("row");
    let own = rotation_record(&k2, &p.pen, &k0_row, 1_000).await;
    let co = predecessor_voice(&own, &p, &p.pen).await;
    let (st, set) = note(&k2, &p.pen, "a note by the rotated key", 5_000).await;
    put(node, &st).await;
    put(node, &own).await;
    assert!(!is_read(node, &st).await, "A: the rotated key's row waits");
    assert!(!kept(node, &set).await);
    assert!(node.awaiting_proof_len() >= 1);
    let before = node.awaiting_proof_reruns();
    put(node, &co).await;
    assert!(
        is_read(node, &st).await,
        "A: the chain closed, the row reads"
    );
    assert!(kept(node, &set).await, "A: its disclosure is kept");
    assert!(node.awaiting_proof_reruns() > before, "A: it was re-run");
    assert_eq!(node.awaiting_proof_len(), 0, "A: nothing waits");
}

/// Order B: two hops K0 -> K1 -> K2. K2's record (both voices) and the note
/// are put while K1's OWN record is not held; K1's record (both voices)
/// lands last.
async fn w7b(dsn: &str) {
    let p = person(dsn).await;
    let k1 = person(dsn).await;
    let k2 = person(dsn).await;
    let node = &p.engine;
    put(node, &p.record).await;
    let k0_row = RowId::of_statement(&p.record).expect("row");
    let k1_own = rotation_record(&k1, &p.pen, &k0_row, 1_000).await;
    let k1_co = predecessor_voice(&k1_own, &p, &p.pen).await;
    let k1_row = RowId::of_statement(&k1_own).expect("row");
    let k2_own = rotation_record(&k2, &p.pen, &k1_row, 2_000).await;
    let k2_co = predecessor_voice(&k2_own, &k1, &p.pen).await;
    let (st, set) = note(&k2, &p.pen, "a note two rotations on", 5_000).await;
    put(node, &k2_own).await;
    put(node, &k2_co).await;
    put(node, &st).await;
    assert!(!is_read(node, &st).await, "B: the row waits");
    let before = node.awaiting_proof_reruns();
    // K1's record: its own voice, then K0's voice over it, LAST.
    put(node, &k1_own).await;
    assert!(!is_read(node, &st).await, "B: K1's chain is not closed yet");
    put(node, &k1_co).await;
    assert!(
        is_read(node, &st).await,
        "B: the row reads once K1's record lands"
    );
    assert!(kept(node, &set).await, "B: its disclosure is kept");
    assert!(node.awaiting_proof_reruns() > before, "B: it was re-run");
    assert_eq!(node.awaiting_proof_len(), 0, "B: nothing waits");
}

macro_rules! both {
    ($name:ident, $f:ident $(, $arg:expr)*) => {
        mod $name {
            use super::*;
            #[test]
            fn sqlite() {
                big(|| $f("sqlite::memory:" $(, $arg)*));
            }
            #[cfg(feature = "postgres")]
            #[test]
            fn postgres() {
                big(|| async {
                    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                        eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                        return;
                    };
                    $f(&dsn $(, $arg)*).await;
                    fresh_pg::drop_pg(&base, &name).await;
                });
            }
        }
    };
}

/// ML-DSA-65 overflows a 2 MB test thread; run on a big one.
fn big<F, Fut>(f: F)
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

both!(
    disclosures_kept_when_the_record_lands_local,
    w1,
    Door::Local
);
both!(disclosures_kept_when_the_record_lands_peer, w1, Door::Peer);
both!(a_grant_projects_when_the_record_lands, w2);
both!(an_unprovable_statement_stays_queued, w3);
both!(the_queue_lets_the_oldest_go, w4);
both!(a_persons_record_landing_last_drains_the_chain, w5);
both!(one_key_holds_at_most_64_places, w6);
both!(
    a_rotated_key_row_reruns_when_the_predecessor_voice_lands,
    w7a
);
both!(a_two_hop_rotation_reruns_when_the_middle_record_lands, w7b);
