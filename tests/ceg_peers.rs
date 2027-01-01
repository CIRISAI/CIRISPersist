//! This device's notes about who announced itself and where a key can be reached: the same questions to SQLite and to
//! the CEG store, with the same expected answers (CIRISPersist#1389, `KEYS.md`, section 5c). And what the CEG store
//! says of traces and of the audit, which it does not keep.
#![cfg(feature = "sqlite")]

use chrono::{DateTime, Duration, TimeZone, Utc};
use ciris_persist::federation::edition2::projection::{KeyProjection, ProjectionSet};
use ciris_persist::federation::self_at_login::BindingProvenance;
use ciris_persist::federation::{Error, FederationDirectory, TransportDestination};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::edition2::identity_ref;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

type Dir = dyn FederationDirectory;

async fn open(address: &str) -> Engine {
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x62; 32]),
        "ceg-peers".into(),
        None,
        None,
    ));
    Engine::with_signer(signer, address).await.expect("open")
}

fn day(n: i64) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap() + Duration::days(n)
}

async fn announce(d: &Dir, id: &str, key: &str, seen: i64) -> Result<(), Error> {
    d.record_announced_peer(id, key, None, None, day(seen))
        .await
}

/// Each peer as "id seen count".
async fn peers(d: &Dir) -> Vec<String> {
    let all = d.list_announced_peers().await.unwrap();
    let day_of = |t: DateTime<Utc>| (t - day(0)).num_days();
    let say = |p: ciris_persist::federation::types::AnnouncedPeer| {
        format!(
            "{} {} {}",
            p.key_id,
            day_of(p.last_seen_at),
            p.announce_count
        )
    };
    all.into_iter().map(say).collect()
}

async fn announced_peers(engine: &Engine) {
    let d = engine.federation_directory();
    let d: &Dir = d.as_ref();
    assert!(peers(d).await.is_empty());
    for (id, key) in [("", "k"), ("a", "")] {
        let why = announce(d, id, key, 1).await.unwrap_err();
        assert!(matches!(why, Error::InvalidArgument(_)), "{why}");
    }
    // the last one seen first; of those seen at one time, the one that was noted first
    for (id, seen) in [("c", 5), ("z", 3), ("a", 3), ("m", 9), ("b", 3)] {
        announce(d, id, "key", seen).await.unwrap();
    }
    assert_eq!(
        peers(d).await,
        ["m 9 1", "c 5 1", "z 3 1", "a 3 1", "b 3 1"]
    );
    // seen again, also at an earlier time; what an announcement does not carry stays
    d.record_announced_peer("c", "key", Some("pqc"), Some("node"), day(4))
        .await
        .unwrap();
    d.record_announced_peer("c", "key", None, None, day(3))
        .await
        .unwrap();
    let c = d.list_announced_peers().await.unwrap();
    let c = c.iter().find(|p| p.key_id == "c").unwrap();
    assert_eq!(
        (c.first_seen_at, c.last_seen_at, c.announce_count),
        (day(5), day(3), 3)
    );
    assert_eq!(c.pubkey_ml_dsa_65_base64.as_deref(), Some("pqc"));
    assert_eq!(c.claimed_identity_type.as_deref(), Some("node"));
    assert_eq!(
        peers(d).await,
        ["m 9 1", "c 3 3", "z 3 1", "a 3 1", "b 3 1"]
    );
    // another key under the same id changes nothing
    let why = announce(d, "z", "another", 8).await.unwrap_err();
    assert!(
        matches!(&why, Error::Conflict(w) if w.contains("announced peer z:")),
        "{why}"
    );
    assert_eq!(peers(d).await[2], "z 3 1");
    // one whose key is held is not listed, and is still there
    let id = identity_ref(&[7; 32]);
    announce(d, &id, "key", 20).await.unwrap();
    assert_eq!(peers(d).await.len(), 6);
    let set = ProjectionSet {
        keys: vec![held_key(&id, "user")],
        revocations: vec![],
    };
    d.upsert_edition2_key_projection(&set).await.unwrap();
    assert_eq!(peers(d).await.len(), 5);

    // the prune: strictly before the time, the oldest first, those of one time as they were noted
    let prune = |to: i64, n: usize| engine.prune_announced_peers_not_seen_since(day(to), n);
    assert_eq!(prune(3, 9).await.unwrap(), 0);
    assert_eq!(prune(30, 0).await.unwrap(), 0);
    assert!(prune(30, usize::MAX).await.is_err());
    assert_eq!(prune(9, 2).await.unwrap(), 2);
    assert_eq!(peers(d).await, ["m 9 1", "a 3 1", "b 3 1"]);
    // one that comes back is a new one, behind those that stayed
    announce(d, "z", "another", 3).await.unwrap();
    assert_eq!(peers(d).await, ["m 9 1", "a 3 1", "b 3 1", "z 3 1"]);
    assert_eq!(prune(9, 9).await.unwrap(), 3);
    assert_eq!(
        prune(30, 9).await.unwrap(),
        2,
        "and the one that is not listed"
    );
    assert!(peers(d).await.is_empty());
}

fn held_key(id: &str, identity_type: &str) -> KeyProjection {
    KeyProjection {
        key_id: id.into(),
        pubkey_ed25519_base64: "A".repeat(44),
        pubkey_ml_dsa_65_base64: "B".repeat(2604),
        identity_type: identity_type.into(),
        valid_from: day(0),
        valid_until: None,
        registration_envelope: serde_json::Value::Null,
        original_content_hash: "cd".repeat(32),
        scrub_signature_classical: String::new(),
        scrub_key_id: id.into(),
        scrub_timestamp: day(0),
        persist_row_hash: "ab".repeat(32),
        attestation_evidence: serde_json::Value::Null,
        record_row_id: [1; 32],
        kid: [1; 32],
    }
}

/// The route of `id` by `kind`, asserted on that day in that epoch.
fn route(id: &str, kind: &str, to: &str, epoch: u64, asserted: i64) -> TransportDestination {
    TransportDestination {
        occurrence_key_id: id.into(),
        transport_kind: kind.into(),
        destination: to.into(),
        asserted_at: day(asserted),
        last_seen_at: None,
        transport_ed25519_pubkey_base64: Some("ed".into()),
        transport_x25519_pubkey_base64: None,
        binding_provenance: BindingProvenance::Rooted,
        epoch,
        retired_at: None,
    }
}

/// What is taken of a route, and which of them go. No door lists them any more, so this is what a host can see.
async fn routes(engine: &Engine) {
    let d = engine.federation_directory();
    let d: &Dir = d.as_ref();
    let put = |r: TransportDestination| async move { d.put_transport_destination(&r).await };
    let mut huge = route("b", "tcp", "huge", 1, 9);
    huge.epoch = u64::MAX;
    assert!(matches!(put(huge).await, Err(Error::InvalidArgument(_))));

    // an agent has no route of its own
    let agent = identity_ref(&[8; 32]);
    let set = ProjectionSet {
        keys: vec![held_key(&agent, "agent")],
        revocations: vec![],
    };
    d.upsert_edition2_key_projection(&set).await.unwrap();
    assert!(matches!(
        put(route(&agent, "tcp", "x", 1, 1)).await,
        Err(Error::InvalidArgument(_))
    ));

    // those that were seen go once they are old, at most as many as asked; one that was only stated stays
    for (id, seen) in [("a", Some(5)), ("b", Some(6)), ("c", Some(8)), ("d", None)] {
        let mut r = route(id, "tcp", "x", 1, 1);
        r.last_seen_at = seen.map(day);
        put(r).await.unwrap();
    }
    // nor does one go that is retired: it keeps older ones out
    let mut retired = route("e", "tcp", "x", 1, 1);
    (retired.last_seen_at, retired.retired_at) = (Some(day(2)), Some(day(2)));
    put(retired).await.unwrap();
    let prune = |before, most| async move {
        let gone = engine.prune_transport_destinations_not_seen_since(day(before), most);
        gone.await.unwrap()
    };
    assert_eq!(prune(5, 9).await, 0);
    assert_eq!(prune(7, 1).await, 1);
    assert_eq!((prune(7, 9).await, prune(7, 9).await), (1, 0));
    // a later one takes the place, and an older one does not
    let mut newer = route("c", "tcp", "y", 2, 1);
    newer.last_seen_at = Some(day(3));
    put(newer).await.unwrap();
    let mut older = route("c", "tcp", "x", 1, 9);
    older.last_seen_at = Some(day(20));
    put(older).await.unwrap();
    assert_eq!(prune(7, 9).await, 1, "the newer one, seen on the third");
    assert_eq!(prune(30, 9).await, 0, "the stated one stays");

    // none is signed
    let signed = d.list_signed_transport_destinations_for("a").await;
    assert!(signed.unwrap().is_empty());
}

#[cfg(not(feature = "ceg-under-test"))] // the switch opens the other store here
#[tokio::test]
async fn the_answers_of_sqlite() {
    let engine = open("sqlite::memory:").await;
    announced_peers(&engine).await;
    routes(&engine).await;
}

#[cfg(feature = "ceg")]
#[tokio::test]
async fn the_answers_of_the_ceg_store() {
    let engine = open("ceg::memory:").await;
    announced_peers(&engine).await;
    routes(&engine).await;
}

#[cfg(feature = "ceg")]
#[tokio::test]
async fn the_notes_are_there_after_an_open() {
    let folder = tempfile::tempdir().unwrap();
    let address = format!("ceg://{}/store", folder.path().display());
    {
        let engine = open(&address).await;
        let d = engine.federation_directory();
        announce(d.as_ref(), "b", "key", 1).await.unwrap();
        let mut seen = route("a", "tcp", "x", 1, 1);
        seen.last_seen_at = Some(day(1));
        d.put_transport_destination(&seen).await.unwrap();
    }
    let engine = open(&address).await;
    let d = engine.federation_directory();
    announce(d.as_ref(), "a", "key", 1).await.unwrap();
    assert_eq!(
        peers(d.as_ref()).await,
        ["b 1 1", "a 1 1"],
        "in the order they were noted"
    );
    let gone = engine.prune_transport_destinations_not_seen_since(day(2), 9);
    assert_eq!(gone.await.unwrap(), 1, "it was there");
}

/// A damaged note is an error where it is read or would be replaced, for it keeps another key or an older route out. It
/// does not keep the others from being pruned.
#[cfg(feature = "ceg")]
#[tokio::test]
async fn a_damaged_note_is_no_missing_one() {
    let folder = tempfile::tempdir().unwrap();
    let store = folder.path().join("store");
    let address = format!("ceg://{}", store.display());
    let hurt = |engine: &Engine| {
        let d = engine.federation_directory();
        async move {
            announce(d.as_ref(), "a", "a key found once", 1)
                .await
                .unwrap();
            announce(d.as_ref(), "b", "key", 1).await.unwrap();
            let r = route("a", "tcp", "a place found once", 1, 1);
            d.put_transport_destination(&r).await.unwrap();
        }
    };
    hurt(&open(&address).await).await;
    for text in ["a key found once", "a place found once"] {
        let mut found = 0;
        for file in std::fs::read_dir(&store).unwrap() {
            let path = file.unwrap().path();
            if !path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("own-")
            {
                continue;
            }
            let mut bytes = std::fs::read(&path).unwrap();
            if let Some(at) = bytes.windows(text.len()).position(|w| w == text.as_bytes()) {
                bytes[at] ^= 1;
                std::fs::write(&path, bytes).unwrap();
                found += 1;
            }
        }
        assert_eq!(found, 1, "{text}");
    }
    let engine = open(&address).await;
    let d = engine.federation_directory();
    let d: &Dir = d.as_ref();
    let newer = route("a", "tcp", "x", 9, 9);
    for why in [
        d.list_announced_peers().await.map(|_| ()).unwrap_err(),
        announce(d, "a", "another", 2).await.unwrap_err(),
        d.put_transport_destination(&newer).await.unwrap_err(),
    ] {
        assert!(why.to_string().contains("damaged"), "{why}");
    }
    let pruned = engine.prune_announced_peers_not_seen_since(day(9), 9).await;
    assert_eq!(pruned.unwrap(), 1, "the other one");
    let pruned = engine
        .prune_transport_destinations_not_seen_since(day(9), 9)
        .await;
    assert_eq!(pruned.unwrap(), 0);
}

/// A sweep by age is refused: 0 would mean that all old traces are gone, and the statements and bytes of those that came in a batch are
/// held. What the doors say of a trace is in `ceg_traces.rs`.
#[cfg(feature = "ceg")]
#[tokio::test]
async fn it_deletes_no_trace_by_age_and_says_so() {
    let engine = open("ceg::memory:").await;
    for n in [9, 0] {
        let said = engine.delete_traces_older_than(day(9), n).await;
        let said = said.unwrap_err().to_string();
        assert!(said.contains("this store keeps no traces"), "{said}");
    }
}

#[cfg(all(feature = "ceg", feature = "cirisaudit"))]
#[tokio::test]
async fn it_keeps_no_audit_and_says_so() {
    let engine = open("ceg::memory:").await;
    let archived = engine.archive_audit_range(day(1), day(2)).await;
    let found = engine.lookup_audit_archive(uuid::Uuid::nil()).await;
    for said in [archived.unwrap_err(), found.unwrap_err()] {
        let said = said.to_string();
        assert!(said.contains("this store keeps no audit"), "{said}");
    }
    assert!(engine.archive_audit_range(day(2), day(1)).await.is_err());
    let entry = ciris_persist::audit::AuditEntry {
        entry_id: "e".into(),
        sequence_number: 1,
        tenant_id: "t".into(),
        actor_id: "a".into(),
        action_type: "test".into(),
        subject_kind: "s".into(),
        subject_id: "s".into(),
        payload: serde_json::Value::Null,
        prev_hash: vec![0; 32],
        entry_hash: vec![1; 32],
        recorded_at: day(1),
        signature: String::new(),
    };
    use ciris_persist::audit::AuditService as _;
    let ciris_persist::AuditDispatch::Ceg(audit) = engine.audit_service() else {
        panic!("another backend")
    };
    let why = audit.record_entry(entry).await.unwrap_err().to_string();
    assert!(why.contains("this store keeps no audit"), "{why}");
}
