//! A notice's delete waits while a membership row about the notice's signer
//! cannot be presented yet: the row is about the signer's key, about the
//! PERSON the signer speaks for (a second device), or about the member whose
//! voice the signer's room key is. SQLite and PostgreSQL.

#![cfg(feature = "sqlite")]

#[path = "common/erase_scene.rs"]
mod erase_scene;

use ciris_persist::ask::produce::{
    counted_removal, file_row, found_room, further_voice, key_record, occurrence, takedown_notice,
    BindingScope, Change, ContentFacts, FileAddress, FileBody, Founder, Founding, GroupKind,
    KeyRecord, Occurrence, OccurrenceKind, RoomKeyFacts, RoomVoice, TakedownNotice,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::Error;
use ciris_persist::Engine;
use erase_scene::*;
use sha2::Digest as _;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, OnceLock};

struct OffsetClock(AtomicI64);

impl ciris_persist::host::clock::Clock for OffsetClock {
    fn now(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc::now() + chrono::Duration::seconds(self.0.load(Ordering::SeqCst))
    }
    fn monotonic(&self) -> std::time::Duration {
        ciris_persist::host::clock::SystemClock.monotonic()
    }
}

fn set_days(d: i64) {
    static C: OnceLock<Arc<OffsetClock>> = OnceLock::new();
    let c = C.get_or_init(|| {
        let c = Arc::new(OffsetClock(AtomicI64::new(0)));
        ciris_persist::host::clock::install(c.clone());
        c
    });
    c.0.store(d * 86_400, Ordering::SeqCst);
}

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn token_of(e: &Error) -> &str {
    match e {
        Error::PurgeRefused { token, .. } => token,
        _ => "(not a purge refusal)",
    }
}

async fn put(e: &Engine, st: &[u8], step: &str) {
    e.put_edition2_statement(st, None)
        .await
        .unwrap_or_else(|err| panic!("{step}: the door keeps it: {err:?}"));
}

async fn holds(e: &Engine, sha: &[u8; 32]) -> bool {
    use ciris_persist::ask::blobs::has;
    if let Some(b) = e.sqlite_backend() {
        return has(b.as_ref(), &[*sha]).await.unwrap()[0];
    }
    #[cfg(feature = "postgres")]
    if let Some(b) = e.postgres_backend() {
        return has(b.as_ref(), &[*sha]).await.unwrap()[0];
    }
    panic!("no backend")
}

/// Who signs the notice and which key the stalled membership row is about.
#[derive(Clone, Copy, Debug)]
enum Signer {
    /// The holder's own key; the row is about that key.
    FirstDevice,
    /// A second device of the holder; the row is about the holder.
    SecondDevice,
    /// A further ROOM key of the holder, seated in the room as the holder's
    /// voice; the row is about the holder.
    RoomKey,
    /// A key that is neither a person of the room nor a seat in it: nobody
    /// with standing signed the notice, so nothing is deleted, with a
    /// stalled membership row in the room or without one.
    Unknown,
}

async fn body(node_dsn: &str, which: Signer) {
    set_days(0);
    let mem = "sqlite::memory:";
    let p = person(0xF1, mem).await; // holds `takedown`
    let b = person(0xF2, mem).await;
    let c = person(0xF3, mem).await; // the author
    let dev = person(0xF4, mem).await; // the holder's second device
    let node = person(0xF5, node_dsn).await;
    let z = person(0xF6, mem).await; // a key nobody holds a record of
    let rk = person(0xF7, mem).await; // the holder's further room key
    for r in [&p.record, &b.record, &c.record] {
        put(&node.engine, r, "the records").await;
    }
    let founders: Vec<Founder> = [&p, &b, &c]
        .iter()
        .map(|x| Founder {
            key: x.pen.iss.clone(),
            role: None,
        })
        .collect();
    let td: &[&str] = &[p.pen.iss.as_str()];
    let founded = found_room(
        &p.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "stalled",
            founders: &founders,
            duty_holders: &[("takedown", td)],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &[9; 32],
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fa = p.engine.sign_draft(&founded.draft).await.expect("p signs");
    let fb = b
        .engine
        .sign_draft(&further_voice(&fa, &b.pen).unwrap())
        .await
        .expect("b signs");
    let fc = c
        .engine
        .sign_draft(&further_voice(&fa, &c.pen).unwrap())
        .await
        .expect("c signs");
    let head = RowId::of_statement(&fa).unwrap().0;
    for s in [&fa, &fb, &fc] {
        put(&node.engine, s, "the founding").await;
    }
    if matches!(which, Signer::SecondDevice) {
        add_device_at(&node.engine, &p, &dev, 600, true, None).await;
    }
    let mut rk_rows: Vec<Vec<u8>> = Vec::new();
    if matches!(which, Signer::RoomKey) {
        // rk is a further room key of the voice p: its record names the room and
        // the voice, and p's list seats it (the voice's add, and the key's own).
        let commitment = ciris_verify_core::edition2::room::seat_commitment(
            &founded.group,
            &rk.pen.kid,
            &p.pen.iss,
            &[7; 32],
        )
        .expect("commitment");
        let xw = vec![0x43u8; 1216];
        let rec = key_record(&KeyRecord {
            key: &rk.key,
            identity_types: &["user"],
            asserted_at_ms: 700,
            valid_until_ms: None,
            evidence: None,
            room: Some(RoomKeyFacts {
                room: &founded.group,
                kind: GroupKind::Community,
                kem_xwing_pubkey: &xw,
                seat_commitment: &commitment,
                voice: Some(&p.pen.iss),
            }),
            issuer: None,
        })
        .expect("room key record");
        let rec = rk.engine.sign_draft(&rec).await.expect("rk signs");
        let rec_row = RowId::of_statement(&rec).unwrap();
        let p_head = RowId::of_statement(&p.record).unwrap();
        let occ = occurrence(
            &p.pen,
            &Occurrence {
                kind: OccurrenceKind::DeviceUnderPerson {
                    bound_key_types: &["user"],
                },
                identity_key_id: &p.pen.iss,
                occurrence_key_id: &rk.pen.iss,
                device_class: "phone",
                asserted_at_ms: 800,
                valid_until_ms: None,
                hardware_attestation: None,
                encryption_pubkeys: None,
                transport: None,
                dial_hints: &[],
                head: &p_head.0,
                further_heads: &[],
                cites: &[rec_row.0],
                room_binding_xwing_pubkey: None,
                for_key_id: None,
                at: BindingScope::Community(&founded.group),
            },
        )
        .expect("occurrence draft");
        let by_voice = p.engine.sign_draft(&occ).await.expect("the voice signs");
        let by_key = rk
            .engine
            .sign_draft(&further_voice(&by_voice, &rk.pen).expect("voice"))
            .await
            .expect("the key signs");
        for st in [&rec, &by_voice, &by_key] {
            put(&node.engine, st, "the room key's seating").await;
        }
        rk_rows = vec![rec, by_voice];
    }
    let signer_is = match which {
        Signer::RoomKey => &rk,
        Signer::FirstDevice => &p,
        Signer::SecondDevice => &dev,
        Signer::Unknown => &z,
    };
    // The file and its bytes.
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
    let bytes: Vec<u8> = b"stalled ".iter().copied().cycle().take(20_000).collect();
    let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(&bytes)));
    let public = FileBody::Public {
        format: "text/plain",
        name: "f.txt",
        codec: None,
    };
    let fd = file_row(
        &c.pen,
        FileAddress::Digest(&digest),
        bytes.len() as u64,
        None,
        &public,
        &facts,
    )
    .expect("file row");
    let file_st = c.engine.sign_draft(&fd.draft).await.expect("c signs");
    let file_id = RowId::of_statement(&file_st).unwrap();
    put(&node.engine, &file_st, "the file row").await;
    node.engine
        .put_file_bytes(&file_id, &bytes)
        .await
        .expect("the bytes are kept");
    let sha: [u8; 32] = sha2::Sha256::digest(&bytes).into();
    // The notice, signed by the holder or by the holder's second device.
    let holders: Vec<&str> = vec![c.pen.iss.as_str()];
    let nd = takedown_notice(
        &signer_is.pen,
        &TakedownNotice {
            legal_basis: "community_standards",
            kind: GroupKind::Community,
            group: &founded.group,
            head: &head,
            content_row: &file_id.0,
            content_sha256: &sha,
            content_holders: &holders,
            claimant: &signer_is.pen.iss,
            jurisdiction: "US",
            good_faith_statement: "in good faith",
            claim_text: "breaks the room's standards",
            counter_notice_channel: None,
            expires_at_ms: None,
            voice: RoomVoice::Public,
            asserted_at_ms: 3100,
        },
    )
    .expect("notice draft");
    let n_st = signer_is.engine.sign_draft(&nd).await.expect("signs");
    let n = RowId::of_statement(&n_st).unwrap();
    if matches!(which, Signer::Unknown | Signer::RoomKey) {
        // The door may refuse a notice by a key it knows nothing of; then
        // there is no row to delete on, and that is the rule.
        if let Err(e) = node.engine.put_edition2_statement(&n_st, None).await {
            eprintln!("UNKNOWN KEY: the door refuses the notice: {e:?}");
            return;
        }
        if matches!(which, Signer::RoomKey) {
            let why = node.engine.edition2_held_reason(n.0).await;
            eprintln!("ROOM KEY: the notice's held reason {why:?}");
            for (what, id) in [
                (
                    "the room key's record",
                    RowId::of_statement(&rk_rows[0]).unwrap(),
                ),
                ("the seating", RowId::of_statement(&rk_rows[1]).unwrap()),
            ] {
                let why = node.engine.edition2_held_reason(id.0).await;
                eprintln!("ROOM KEY: {what} held reason {why:?}");
            }
        }
        // The node holds an execution of it (as a replicated one) and the
        // bytes, and a stalled row in the room.
        use ciris_persist::federation::steward_purge::{
            origin, selection_digest, PurgeExecution, PurgePlane, PurgeTombstone,
        };
        let notice_id = hex::encode(n.0);
        let rec = format!("blob:{}", hex::encode(sha));
        let at = ciris_persist::host::clock::now();
        node.engine
            .federation_directory()
            .purge_put_execution(
                &PurgeExecution {
                    notice_id: notice_id.clone(),
                    selection_digest: selection_digest(&[rec.as_str()]),
                    claimant_key_id: signer_is.pen.iss.clone(),
                    legal_basis: "community_standards".to_owned(),
                    record_count: 1,
                    notice_jcs: String::new(),
                    cosignatures_json: "[]".to_owned(),
                    executed_by: signer_is.pen.iss.clone(),
                    origin: origin::REPLICATED.to_owned(),
                    executed_at: at,
                    admitted_at: at,
                    finalized_at: None,
                },
                &[PurgeTombstone {
                    notice_id,
                    ordinal: 0,
                    plane: PurgePlane::Blob,
                    record_ref: hex::encode(sha),
                    derived_from: None,
                }],
            )
            .await
            .expect("the execution is recorded");
    } else if matches!(which, Signer::SecondDevice) {
        // Today a second device's notice is not read as an act of the duty
        // holder, so it is refused; this flips with the Kernel release that
        // reads a device's act as the person's. The case with the first
        // device is the working one.
        put(&node.engine, &n_st, "the notice").await;
        let e = node
            .engine
            .takedown_tombstone(&n)
            .await
            .expect_err("a second device's notice is not yet an act of the holder");
        assert!(
            format!("{e:?}").contains("takedown_unauthorised"),
            "the second device's notice is refused as unauthorised: {e:?}"
        );
        return;
    } else {
        put(&node.engine, &n_st, "the notice").await;
        node.engine
            .takedown_tombstone(&n)
            .await
            .unwrap_or_else(|e| panic!("{which:?}: the notice is executed: {e:?}"));
    }

    // A removal of `b` counted over the founding; a second removal, about the
    // signer's person (or key), counted over the first. Held first, the
    // second names a roster version nobody holds yet.
    let removal = |member: &str, over: &[u8; 32], at: u64| {
        counted_removal(
            &p.pen,
            &Change {
                kind: GroupKind::Community,
                group: &founded.group,
                member,
                head: over,
                effective_at_ms: at,
                asserted_at_ms: at,
                voice: RoomVoice::Public,
                voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            },
            at,
            &[],
            None,
        )
        .expect("removal draft")
    };
    let rm1 = p
        .engine
        .sign_draft(&removal(&b.pen.iss, &head, 4000))
        .await
        .expect("signs");
    let rm1_c = c
        .engine
        .sign_draft(&further_voice(&rm1, &c.pen).unwrap())
        .await
        .expect("signs");
    let rm1_id = RowId::of_statement(&rm1).unwrap().0;
    let about = &p.pen.iss;
    let rm2 = p
        .engine
        .sign_draft(&removal(about, &rm1_id, 9_000_000))
        .await
        .expect("signs");
    let rm2_c = c
        .engine
        .sign_draft(&further_voice(&rm2, &c.pen).unwrap())
        .await
        .expect("signs");
    for s in [&rm2, &rm2_c] {
        put(&node.engine, s, "the stalled membership row").await;
    }
    set_days(31);
    if matches!(which, Signer::Unknown) {
        // PRINTED with the result: whatever the answer, nothing is deleted.
        let r = node.engine.purge_finalize(&hex::encode(n.0)).await;
        println!("UNKNOWN KEY: purge_finalize answers {r:?}");
        if let Ok(f) = &r {
            assert_eq!(
                (f.blobs_evicted, f.rows_dropped),
                (0, 0),
                "a notice nobody with standing signed deletes nothing: {f:?}"
            );
        }
        assert!(
            holds(&node.engine, &sha).await,
            "a notice nobody with standing signed leaves the bytes"
        );
        set_days(0);
        return;
    }
    let e = node
        .engine
        .purge_finalize(&hex::encode(n.0))
        .await
        .expect_err(&format!(
            "{which:?}: the delete waits while a membership row about the signer is not presentable"
        ));
    eprintln!("{which:?}: the first refusal: {e:?}");
    assert_eq!(
        token_of(&e),
        "takedown_content_unbound",
        "{which:?}: the refusal is the retryable one: {e:?}"
    );
    assert!(
        holds(&node.engine, &sha).await,
        "{which:?}: a refused delete leaves the bytes"
    );
    if matches!(which, Signer::RoomKey) {
        // The refusal names the stalled membership row about the voice the
        // room key belongs to: the room key is read as that member.
        assert!(
            format!("{e:?}").contains("a membership row about the notice's signer"),
            "the room key's notice waits on the row about its voice: {e:?}"
        );
        set_days(0);
        return;
    }
    for s in [&rm1, &rm1_c] {
        put(&node.engine, s, "the missing roster version").await;
    }
    let f = node
        .engine
        .purge_finalize(&hex::encode(n.0))
        .await
        .unwrap_or_else(|e| panic!("{which:?}: the missing row arrived, the delete runs: {e:?}"));
    assert_eq!(
        f.blobs_evicted, 1,
        "{which:?}: the delete follows the complete reading: {f:?}"
    );
    assert!(
        !holds(&node.engine, &sha).await,
        "{which:?}: the bytes are gone"
    );
    set_days(0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stalled_row_about_the_signers_key_holds_the_delete_on_sqlite() {
    let _g = SERIAL.lock().await;
    body("sqlite::memory:", Signer::FirstDevice).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_devices_notice_is_refused_today_on_sqlite() {
    let _g = SERIAL.lock().await;
    body("sqlite::memory:", Signer::SecondDevice).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_notice_by_a_key_with_no_standing_deletes_nothing_on_sqlite() {
    let _g = SERIAL.lock().await;
    body("sqlite::memory:", Signer::Unknown).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stalled_row_about_the_voice_of_the_signers_room_key_refuses_the_delete_on_sqlite() {
    let _g = SERIAL.lock().await;
    body("sqlite::memory:", Signer::RoomKey).await;
}

#[cfg(feature = "postgres")]
async fn on_postgres(which: Signer) {
    let _g = SERIAL.lock().await;
    let Some((admin, names, d)) = pg_dbs(1).await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let out = tokio::task::LocalSet::new()
        .run_until({
            let dsn = d[0].clone();
            async move { tokio::task::spawn_local(async move { body(&dsn, which).await }).await }
        })
        .await;
    drop_dbs(&admin, names).await;
    if let Err(e) = out {
        std::panic::resume_unwind(e.into_panic());
    }
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn a_stalled_row_holds_the_delete_on_postgres() {
    on_postgres(Signer::FirstDevice).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn a_second_devices_notice_is_refused_today_on_postgres() {
    on_postgres(Signer::SecondDevice).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn a_notice_by_a_key_with_no_standing_deletes_nothing_on_postgres() {
    on_postgres(Signer::Unknown).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn a_stalled_row_about_the_voice_of_the_signers_room_key_refuses_the_delete_on_postgres() {
    on_postgres(Signer::RoomKey).await;
}
