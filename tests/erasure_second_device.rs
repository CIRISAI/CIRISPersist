//! A withdrawal of a row by its author: another device of the author keeps
//! its copy, a stranger's node cuts it (SQLite).

#![cfg(feature = "sqlite")]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    content_row, content_withdraw, found_room, further_voice, key_record, occurrence, BindingScope,
    ContentFacts, Founder, Founding, GroupKind, KeyRecord, Occurrence, OccurrenceKind, Pen,
    Retraction, RoomVoice,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;
use std::path::Path;
use std::sync::Arc;

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
    key: ciris_crypto::composite::CompositePublicKey,
}

async fn person(seed: u8, dsn: &str) -> Person {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "kept-row").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("kept-row-{seed}"),
        Some(Arc::new(mldsa)),
        Some("kept-row".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = ciris_persist::federation::edition2::produce::composite_public_key(&signer)
        .await
        .expect("key");
    let rec: Draft = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
        key,
    }
}

fn found_on_disk(root: &Path, marks: &[Vec<u8>]) -> Vec<(String, String)> {
    let mut hits = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let Ok(bytes) = std::fs::read(&p) else {
                continue;
            };
            for m in marks {
                if bytes.windows(m.len()).any(|w| w == m.as_slice()) {
                    hits.push((
                        p.display().to_string(),
                        String::from_utf8_lossy(m).into_owned(),
                    ));
                }
            }
        }
    }
    hits
}

async fn add_device(store: &Engine, p: &Person, dev: &Person, at_ms: u64, concluded: bool) {
    let rec = key_record(&KeyRecord {
        key: &dev.key,
        identity_types: &["user"],
        // Before the occurrence that binds it (`at_ms`, 600 in every case):
        // a key speaks from its record's instant.
        asserted_at_ms: 550,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&p.pen.iss),
    })
    .expect("device record draft");
    let dev_record = dev.engine.sign_draft(&rec).await.expect("device signs");
    if concluded {
        store
            .put_edition2_statement(&dev_record, None)
            .await
            .expect("device record");
    }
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
            asserted_at_ms: at_ms,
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
    for st in [&by_p, &by_d] {
        store
            .put_edition2_statement(st, None)
            .await
            .expect("device add held");
    }
}

/// A withdrawal of a row by its author: a node that is another device of the
/// author keeps its copy (the person's own); a node that is no device of the
/// author cuts it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_device_of_the_author_keeps_its_copy() {
    let home = tempfile::tempdir().expect("home");
    let dsn_d = format!("sqlite:///{}", home.path().join("device.db").display());
    let dsn_x = format!("sqlite:///{}", home.path().join("other.db").display());
    let signers = tempfile::tempdir().expect("signers");
    let sdsn = format!("sqlite:///{}", signers.path().join("s.db").display());
    let a = person(0xD1, &sdsn).await;
    let d = person(0xD2, &dsn_d).await;
    let x = person(0xD3, &dsn_x).await;
    add_device(&d.engine, &a, &d, 600, true).await;
    x.engine
        .put_edition2_statement(&a.record, None)
        .await
        .expect("a's record");
    let founders = vec![Founder {
        key: a.pen.iss.clone(),
        role: None,
    }];
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "second device",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &[5; 32],
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fa = a.engine.sign_draft(&founded.draft).await.expect("a signs");
    let head = RowId::of_statement(&fa).unwrap().0;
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
    let mark = b"SECOND-DEVICE-MARK".to_vec();
    let msg = Value::Map(vec![
        (Value::Text("n".into()), Value::Uint(1)),
        (
            Value::Text("text".into()),
            Value::Text(String::from_utf8(mark.clone()).unwrap()),
        ),
    ]);
    let chat_d = content_row(&a.pen, "chat:message:v1", &msg, &facts).expect("chat");
    let chat = a.engine.sign_blind_draft(&chat_d).await.expect("signs");
    let w = content_withdraw(
        &a.pen,
        &Retraction {
            target_statement: &chat,
            head: &head,
            voice: RoomVoice::Public,
            asserted_at_ms: 3000,
        },
    )
    .expect("withdraw draft");
    let w = a.engine.sign_draft(&w).await.expect("signs");
    for node in [&d.engine, &x.engine] {
        node.put_edition2_statement(&fa, None)
            .await
            .expect("founding");
        node.put_edition2_statement(&chat, None)
            .await
            .expect("chat");
    }
    assert!(
        !found_on_disk(home.path(), std::slice::from_ref(&mark)).is_empty(),
        "the scan finds the text before the withdrawal"
    );
    for node in [&d.engine, &x.engine] {
        node.put_edition2_statement(&w, None)
            .await
            .expect("withdrawal");
    }
    let hits = found_on_disk(home.path(), &[mark]);
    assert!(
        hits.iter().any(|(f, _)| f.contains("device.db")),
        "the author's other device keeps its copy: {hits:?}"
    );
    assert!(
        !hits.iter().any(|(f, _)| f.contains("other.db")),
        "a node that is no device of the author cuts its copy: {hits:?}"
    );
}
