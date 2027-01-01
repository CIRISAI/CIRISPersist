//! How a node can be dialled: the hints a device keeps from a code it was shown, through the engine's doors and beside
//! SQLite (`design/ceg-store/step2/DIAL.md`, CIRISPersist#1389).
#![cfg(feature = "sqlite")]

#[path = "common/agent_scene.rs"]
mod agent_scene;
#[path = "common/erase_scene.rs"]
mod erase_scene;
#[path = "common/scene_clock.rs"]
mod scene_clock;

use agent_scene::{hold, owns, M};
use ciris_persist::ask::produce::BindingScope;
use ciris_persist::federation::edition2::contact::{
    ContactKind, DialHint, DialHints, MAX_DIAL_HINTS, MAX_DIAL_HINT_BODY_BYTES,
    MAX_DIAL_HINT_PAYLOAD_BYTES, TRANSPORT_IDENTITY_LEN,
};
use ciris_persist::federation::Error;
use ciris_verify_core::edition2::identity_ref;
use ed25519_dalek::SigningKey;
use erase_scene::typed_person;

fn node(n: u8) -> String {
    identity_ref(&[n; 32])
}

fn hints(node: &str, words: &[(u8, &[u8])]) -> DialHints {
    DialHints {
        node: node.to_owned(),
        transport_identity: vec![7; TRANSPORT_IDENTITY_LEN],
        hints: words
            .iter()
            .map(|(tag, body)| DialHint {
                tag: *tag,
                body: body.to_vec(),
            })
            .collect(),
        identity: None,
        kind: None,
        recorded_at_ms: -5,
    }
}

fn token(e: &Error) -> String {
    format!("{e:?}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_a_code_says_is_kept_by_node() {
    scene_clock::now();
    let e = typed_person(0x31, M, "user").await.engine;
    assert_eq!(e.list_dial_hints().await.unwrap(), []);
    assert_eq!(e.dial_hints_for(&node(1)).await.unwrap(), None);

    // an unknown tag, bytes that are no text, and no hint at all
    let mut first = hints(&node(1), &[(1, b"host:1"), (200, &[0, 255, 34]), (1, b"")]);
    first.identity = Some(node(9));
    first.kind = Some(ContactKind::User);
    let before = scene_clock::now().timestamp_millis();
    e.record_dial_hints(first.clone()).await.unwrap();
    let held = e.dial_hints_for(&node(1)).await.unwrap().unwrap();
    // the time is this device's own
    assert!(held.recorded_at_ms >= before && held.recorded_at_ms <= before + 60_000);
    first.recorded_at_ms = held.recorded_at_ms;
    assert_eq!(held, first);

    // the same node again: what it had is replaced whole
    e.record_dial_hints(hints(&node(1), &[])).await.unwrap();
    let held = e.dial_hints_for(&node(1)).await.unwrap().unwrap();
    assert_eq!(
        (held.hints.len(), held.identity, held.kind),
        (0, None, None)
    );
    assert_eq!(e.list_dial_hints().await.unwrap().len(), 1);

    for n in [5, 3, 8, 2] {
        e.record_dial_hints(hints(&node(n), &[(n, b"x")]))
            .await
            .unwrap();
    }
    let all = e.list_dial_hints().await.unwrap();
    let nodes: Vec<String> = all.iter().map(|h| h.node.clone()).collect();
    let mut sorted: Vec<String> = [1, 2, 3, 5, 8].map(node).to_vec();
    sorted.sort();
    assert_eq!(nodes, sorted);

    assert!(e.remove_dial_hints(&node(3)).await.unwrap());
    assert!(!e.remove_dial_hints(&node(3)).await.unwrap());
    assert_eq!(e.dial_hints_for(&node(3)).await.unwrap(), None);
    assert_eq!(e.list_dial_hints().await.unwrap().len(), 4);
}

/// What the door refuses writes nothing, and leaves what was there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_refused_changes_nothing() {
    scene_clock::now();
    let (n, owner) = (
        typed_person(0x32, M, "node").await,
        typed_person(0x33, M, "user").await,
    );
    let e = &n.engine;
    let id = &n.pen.iss;
    hold(e, &[owner.record.clone(), n.record.clone()]).await;
    hold(e, &owns(&owner, &n, BindingScope::SelfScope, 500).await).await;
    e.record_dial_hints(hints(id, &[(1, b"good")]))
        .await
        .unwrap();
    let kept = e.list_dial_hints().await.unwrap();

    let long = vec![1; MAX_DIAL_HINT_BODY_BYTES + 1];
    let full = vec![1; MAX_DIAL_HINT_BODY_BYTES];
    let many: Vec<(u8, &[u8])> = vec![(1, b""); MAX_DIAL_HINTS + 1];
    let bytes = MAX_DIAL_HINT_PAYLOAD_BYTES / MAX_DIAL_HINT_BODY_BYTES + 1;
    let mut short = hints(id, &[]);
    short.transport_identity.pop();
    let mut out_of_bounds = vec![hints(id, &[(1, &long)]), hints(id, &many), short];
    // as many as may be, each as long as it may be, are too much together
    assert!(bytes <= MAX_DIAL_HINTS, "that is another case then");
    out_of_bounds.push(hints(id, &vec![(1, &full[..]); bytes]));
    for h in out_of_bounds {
        let no = e.record_dial_hints(h).await.unwrap_err();
        assert!(token(&no).contains("dial_hint_out_of_bounds"), "{no:?}");
    }
    // a transport key is no federation key: neither the node's nor its owner's
    for seed in [0x32, 0x33] {
        let mut h = hints(id, &[]);
        let key = SigningKey::from_bytes(&[seed; 32]).verifying_key();
        h.transport_identity[32..].copy_from_slice(key.as_bytes());
        let no = e.record_dial_hints(h).await.unwrap_err();
        assert!(
            token(&no).contains("fedcode_transport_is_federation_key"),
            "{no:?}"
        );
    }
    e.record_dial_hints(hints("no id", &[])).await.unwrap_err();
    assert_eq!(e.list_dial_hints().await.unwrap(), kept);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn they_are_there_after_a_close_and_an_open() {
    scene_clock::now();
    let home = tempfile::tempdir().unwrap();
    let dsn = format!("sqlite:///{}", home.path().join("node.db").display());
    let e = typed_person(0x34, &dsn, "user").await.engine;
    e.record_dial_hints(hints(&node(1), &[(1, b"host:1")]))
        .await
        .unwrap();
    e.record_dial_hints(hints(&node(2), &[])).await.unwrap();
    e.remove_dial_hints(&node(2)).await.unwrap();
    let kept = e.list_dial_hints().await.unwrap();
    drop(e);
    let e = typed_person(0x34, &dsn, "user").await.engine;
    assert_eq!(e.list_dial_hints().await.unwrap(), kept);
    assert_eq!(kept.len(), 1);
}

#[cfg(feature = "ceg-under-test")]
mod ceg {
    use super::*;
    use ciris_persist::federation::FederationDirectory;
    use ciris_persist::store::ceg::{for_tests, CegBackend};
    use ciris_persist::store::{sqlite::SqliteBackend, Backend};
    use sha2::{Digest as _, Sha256};
    use std::path::Path;

    async fn sqlite(folder: &Path) -> SqliteBackend {
        let file = folder.join("old.db");
        let old = SqliteBackend::open(file.to_string_lossy()).await.unwrap();
        old.run_migrations().await.unwrap();
        old
    }

    /// Random calls to both, every read compared after each, with a close and an open now and then.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_same_answers_as_sqlite() {
        let home = tempfile::tempdir().unwrap();
        let old = sqlite(home.path()).await;
        let mut new = CegBackend::open(home.path().join("new")).await.unwrap();
        let mut dice = ciris_persist::store::ceg::shifted(1389);
        let mut roll = move |sides: u64| {
            dice = dice
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (dice >> 33) % sides
        };
        // the store takes any text as a node's id, and gives them in the order of the text
        let mut nodes: Vec<String> = (0..8).map(node).collect();
        nodes.extend(["", "a", "B", "é", "a\"b"].map(Into::into));
        let (mut removed, mut most, mut replaced, mut none) = (0, 0, 0, 0);
        for step in 0..600 {
            let n = &nodes[roll(nodes.len() as u64) as usize];
            if roll(3) == 0 {
                let gone = old.remove_dial_hints(n).await.unwrap();
                assert_eq!(new.remove_dial_hints(n).await.unwrap(), gone, "{step}");
                removed += u32::from(gone);
                none += u32::from(!gone);
            } else {
                let body: Vec<u8> = (0..roll(5)).map(|_| roll(256) as u8).collect();
                let mut h = hints(n, &[(roll(256) as u8, &body[..])][..roll(2) as usize]);
                h.recorded_at_ms = roll(1 << 40) as i64 - (1 << 39);
                h.kind = [None, Some(ContactKind::User), Some(ContactKind::Node)][roll(3) as usize];
                h.identity = (roll(2) == 0).then(|| node(roll(9) as u8));
                let held = old.dial_hints_for(n).await.unwrap();
                replaced += u32::from(held.is_some_and(|held| held != h));
                old.put_dial_hints(&h).await.unwrap();
                new.put_dial_hints(&h).await.unwrap();
            }
            for n in &nodes {
                let held = old.dial_hints_for(n).await.unwrap();
                assert_eq!(new.dial_hints_for(n).await.unwrap(), held, "{step}");
            }
            let all = old.list_dial_hints().await.unwrap();
            assert_eq!(new.list_dial_hints().await.unwrap(), all, "{step}");
            most = most.max(all.len());
            if step % 150 == 149 {
                drop(new);
                new = CegBackend::open(home.path().join("new")).await.unwrap();
            }
        }
        let met = [removed, none, replaced];
        // removed, none to remove, replaced by another word
        let enough = met.iter().zip([80, 50, 170]).all(|(n, floor)| *n >= floor);
        assert!(enough && most > 8, "{met:?} {most}");
    }

    /// Change one byte of this text where the store's facts have it. The store is closed.
    fn damage(folder: &Path, text: &str) {
        let mut places = 0;
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if !path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("own-")
            {
                continue;
            }
            let mut bytes = std::fs::read(&path).unwrap();
            for i in 0..bytes.len().saturating_sub(text.len()) {
                if bytes[i..].starts_with(text.as_bytes()) {
                    bytes[i] ^= 1;
                    places += 1;
                }
            }
            std::fs::write(&path, bytes).unwrap();
        }
        assert!(places > 0, "{text} is in no fact");
    }

    /// A damaged hint is an error to who asks for its node, and the list serves the rest. The host is told of it by its key. A
    /// new code mends it, and it can be removed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_damaged_hint_is_never_none() {
        let home = tempfile::tempdir().unwrap();
        for mend in [true, false] {
            let folder = home.path().join(mend.to_string());
            let new = CegBackend::open(&folder).await.unwrap();
            for n in [1, 2] {
                let mut h = hints(&node(n), &[]);
                h.recorded_at_ms = 770_000 + i64::from(n);
                new.put_dial_hints(&h).await.unwrap();
            }
            drop(new);
            damage(&folder, "770001");
            let new = CegBackend::open(&folder).await.unwrap();
            assert!(new.dial_hints_for(&node(1)).await.is_err());
            let left = new.list_dial_hints().await.unwrap();
            assert_eq!(left.iter().map(|h| &h.node).collect::<Vec<_>>(), [&node(2)]);
            assert_eq!(new.for_tests().may_have_lacked("list_dial_hints"), 1);
            let told = new.news().damaged;
            assert_eq!((told.len(), told[0].kind), (1, "DIAL_HINTS"));
            assert_eq!(told[0].keys, [Sha256::digest(node(1)).to_vec()]);
            assert!(new.dial_hints_for(&node(2)).await.unwrap().is_some());
            if mend {
                let again = hints(&node(1), &[(1, b"new")]);
                new.put_dial_hints(&again).await.unwrap();
                assert_eq!(new.dial_hints_for(&node(1)).await.unwrap(), Some(again));
            } else {
                assert!(new.remove_dial_hints(&node(1)).await.unwrap());
                assert_eq!(new.dial_hints_for(&node(1)).await.unwrap(), None);
            }
            assert_eq!(
                new.list_dial_hints().await.unwrap().len(),
                1 + usize::from(mend)
            );
        }
    }

    /// In a store that lost facts "none" is said and counted. What is there is given, a code can be recorded, and a held hint can be
    /// removed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn what_records_lost_counts() {
        let home = tempfile::tempdir().unwrap();
        let new = CegBackend::open(home.path()).await.unwrap();
        new.put_dial_hints(&hints(&node(1), &[])).await.unwrap();
        drop(new);
        for_tests::say_facts_were_lost(home.path()).unwrap();
        let new = CegBackend::open(home.path()).await.unwrap();
        new.put_dial_hints(&hints(&node(2), &[])).await.unwrap();
        assert!(new.dial_hints_for(&node(1)).await.unwrap().is_some());
        assert!(new.remove_dial_hints(&node(2)).await.unwrap());
        let reads = ["dial_hints_for", "list_dial_hints", "remove_dial_hints"];
        let given = || reads.map(|read| new.for_tests().may_have_lacked(read));
        assert_eq!(given(), [0; 3], "all of it was there");
        assert_eq!(new.dial_hints_for(&node(3)).await.unwrap(), None);
        assert_eq!(new.list_dial_hints().await.unwrap().len(), 1);
        assert!(!new.remove_dial_hints(&node(3)).await.unwrap());
        assert_eq!(given(), [1; 3]);
    }

    /// What a code said is in no file once it was replaced or removed, when the call has returned. The key stays: a hash of
    /// the node's id.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_removed_contact_leaves_no_hint_in_a_file() {
        let home = tempfile::tempdir().unwrap();
        let new = CegBackend::open(home.path()).await.unwrap();
        let found = |marks: &[&[u8]]| {
            let marks: Vec<Vec<u8>> = marks.iter().map(|m| m.to_vec()).collect();
            erase_scene::found_on_disk(home.path(), &marks).len()
        };
        let (n, person) = (node(1), node(9));
        let mut h = hints(&n, &[]);
        h.identity = Some(person.clone());
        new.put_dial_hints(&h).await.unwrap();
        assert!(found(&[person.as_bytes()]) > 0);
        new.put_dial_hints(&hints(&n, &[])).await.unwrap();
        assert!(found(&[person.as_bytes()]) == 0 && found(&[n.as_bytes()]) > 0);
        assert!(new.remove_dial_hints(&n).await.unwrap());
        assert_eq!(found(&[n.as_bytes()]), 0);
        assert!(found(&[&Sha256::digest(&n)[..]]) > 0, "the key");
    }
}
