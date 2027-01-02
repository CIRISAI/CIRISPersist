//! The secrets that an agent keeps, over the trait ([`SecretsService`]): each scene on the store that the address gives, and
//! the same calls by chance on SQLite and on the new store beside each other. What SQLite answers to those is kept in
//! `tests/answers/secrets/` (`tests/common/answers.rs` says how), so the comparison outlives its service. Lines that go with that service
//! have the word `AT-THE-CUT`.
//!
//! **What the files have of a secret:** the texts are the few made-up words of `TEXTS`, and stand there as they are where a call gives
//! them back. Of a sealed text there is its length, of a new key that it was made, and an id is its number in the order of coming, for these
//! are drawn anew in each run. No key, no sealed text and no HMAC is in them.
//!
//! What needs the seal of the platform or the power to go is in `src/store/ceg/tables/secrets/tests.rs`.
#![cfg(all(feature = "secrets", feature = "sqlite"))] // AT-THE-CUT: "sqlite"
#![allow(unreachable_patterns)]

#[cfg(feature = "ceg-under-test")]
#[path = "common/answers.rs"]
mod answers;
#[cfg(feature = "ceg-under-test")]
#[path = "common/on_disk.rs"]
mod on_disk;

use std::collections::HashSet;
use std::sync::Arc;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::pipeline::classify::Sensitivity;
use ciris_persist::secrets::sqlite::SqliteSecretsBackend; // AT-THE-CUT
use ciris_persist::secrets::types::{
    AccessOp, DecapsulationContext, DetectedSecret, FilterUpdateRequest, MasterKeyRef,
    MasterKeyState, SecretReference, SecretsListFilter,
};
use ciris_persist::secrets::{SecretsError, SecretsService};
use ciris_persist::signing::LocalSigner;
use ciris_persist::{BackendDispatch, ClaimResult, Engine};
use ed25519_dalek::SigningKey;
use uuid::Uuid;

async fn open(address: &str) -> Engine {
    let seed = [0x5E; 32];
    let pqc = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "secrets").expect("a key");
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        "secrets".into(),
        Some(Arc::new(pqc)),
        Some("secrets".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer, address).await;
    engine.expect("an engine")
}

/// Run this with the secrets of the store that the engine has.
macro_rules! with_secrets {
    ($engine:expr, $s:ident => $scene:expr) => {
        match $engine.backend() {
            // AT-THE-CUT
            BackendDispatch::Sqlite(store) => {
                let $s = &SqliteSecretsBackend::new(store.conn_handle());
                $scene.await
            }
            #[cfg(feature = "ceg")]
            BackendDispatch::Ceg(store) => {
                let $s = &**store;
                $scene.await
            }
            _ => panic!("another store"),
        }
    };
}

macro_rules! scenes {
    ($($name:ident;)*) => {$(
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn $name() {
            let engine = open("sqlite::memory:").await;
            with_secrets!(engine, s => scene::$name(s));
        }
    )*};
}
scenes! {
    a_life_from_the_first_key_to_the_last_look;
    two_claims_of_one_text_give_one_secret;
    a_text_that_comes_in_is_searched_and_its_secrets_kept;
    without_patterns_a_text_comes_back_as_it_is;
    a_detected_secret_keeps_the_id_and_all_that_was_said_of_it;
    the_same_again_is_there_already;
    the_same_text_under_another_id_is_the_first_one;
    an_id_that_has_another_text_is_refused;
    an_empty_or_wrong_member_is_refused;
    first_keys_at_one_time_leave_one_active;
}

fn me() -> String {
    "me".to_owned()
}

fn detected(uuid: &str, value: &str) -> DetectedSecret {
    DetectedSecret {
        secret_uuid: uuid.to_owned(),
        value: value.to_owned(),
        description: "GitHub PAT".to_owned(),
        sensitivity: Sensitivity::High,
        detected_pattern: "regex:github_pat_v1".to_owned(),
        context_hint: Some("found in tool_args.token".to_owned()),
        source_message_id: Some("msg-123".to_owned()),
        auto_decapsulate_for_actions: vec!["tool".to_owned()],
        manual_access_only: false,
    }
}

fn new_id() -> String {
    Uuid::new_v4().to_string()
}

fn config(new_config: serde_json::Value) -> FilterUpdateRequest {
    FilterUpdateRequest {
        config_id: "global".into(),
        new_config,
    }
}

async fn list(s: &impl SecretsService) -> Vec<SecretReference> {
    let all = s.list_stored_secrets(100, SecretsListFilter::default());
    all.await.expect("a list")
}

fn is_invalid<T>(answer: &Result<T, SecretsError>) -> bool {
    matches!(answer, Err(SecretsError::InvalidArgument(_)))
}

/// The scenes of SQLite's own tests.
mod scene {
    use super::*;
    use serde_json::json;

    pub async fn a_life_from_the_first_key_to_the_last_look(s: &impl SecretsService) {
        let before = s.encrypt("too early").await;
        assert!(matches!(before, Err(SecretsError::Crypto(_))));
        assert!(!s.is_healthy().await.expect("an answer"));
        let key = s.rotate_master_key(None, me()).await.expect("a key");
        assert!(matches!(key, MasterKeyRef::Software { handle } if !handle.is_empty()));

        let sealed = s.encrypt("a payload").await.expect("sealed");
        assert_eq!(s.decrypt(&sealed).await.expect("opened"), "a payload");
        assert!(s.test_encryption().await.expect("an answer"));

        for value in ["value-1", "value-2"] {
            s.store_secret("a name".into(), value.into(), me())
                .await
                .expect("stored");
        }
        let read = s.retrieve_secret("a name", me()).await.expect("read");
        assert_eq!(read.as_deref(), Some("value-2"), "the newest of a name");
        assert_eq!(
            s.retrieve_secret("no name", me()).await.expect("read"),
            None
        );

        let listed = list(s).await;
        assert_eq!(listed.len(), 2);
        assert!(listed[0].last_accessed.is_some() && listed[1].last_accessed.is_none());
        let uuid = &listed[1].uuid;
        let recalled = s.recall_secret(uuid, "why".into(), me(), true).await;
        let recalled = recalled.expect("recalled").expect("an answer");
        assert_eq!(recalled.value.as_deref(), Some("value-1"));
        assert!(s.forget_secret(uuid, me()).await.expect("forgotten"));
        assert!(!s.forget_secret(uuid, me()).await.expect("an answer"));
        let recalled = s.recall_secret(uuid, "after".into(), me(), true).await;
        assert!(!recalled.expect("recalled").expect("an answer").found);

        assert_eq!(s.get_filter_config().await.expect("a filter").version, 0);
        let set = s.update_filter_config(config(json!({"patterns": ["api_key"]})), me());
        assert_eq!(set.await.expect("set").new_version, 1);
        let filter = s.get_filter_config().await.expect("a filter");
        assert_eq!(filter.version, 1);
        assert_eq!(filter.config_value, json!({"patterns": ["api_key"]}));

        let looks = s.get_access_logs(Some(uuid), 100).await.expect("the looks");
        let did: Vec<_> = looks.iter().map(|l| (l.operation, l.success)).collect();
        use AccessOp::{Forget, Recall, Store};
        let wanted = [
            (Recall, true),
            (Forget, false),
            (Forget, true),
            (Recall, true),
            (Store, true),
        ];
        assert_eq!(did, wanted, "the latest first");
        let all = s.get_access_logs(None, 100).await.expect("the looks");
        assert!(all.windows(2).all(|two| two[0].log_id == two[1].log_id + 1));

        let stats = s.get_service_stats().await.expect("the statistics");
        assert!(stats.encryption_enabled && !stats.hardware_key_active);
        assert_eq!(stats.master_key, MasterKeyState::Usable);
        assert_eq!((stats.total_secrets, stats.active_filters), (1, 1));
        assert!(s.is_healthy().await.expect("an answer"));
        match s.migrate_to_hardware_key(me()).await {
            Ok(MasterKeyRef::Hardware { .. }) | Err(SecretsError::HardwareKeyUnavailable(_)) => {}
            other => panic!("{other:?}"),
        }
        // a pattern is a record and no text
        let searched = s.process_incoming_text("x", "y", me()).await;
        assert!(matches!(searched, Err(SecretsError::Internal(_))));
        let context = DecapsulationContext {
            action_type: "tool".into(),
            accessor: me(),
            purpose: "why".into(),
            trace_id: None,
            thought_id: None,
        };
        let opened = s.decapsulate_secrets_in_parameters("tool", json!({}), context);
        assert!(matches!(opened.await, Err(SecretsError::Internal(_))));
    }

    pub async fn two_claims_of_one_text_give_one_secret(s: &impl SecretsService) {
        s.rotate_master_key(None, me()).await.expect("a key");
        let claim = |who: &str| {
            let actions = vec!["tool".into()];
            s.try_claim_secret(
                "one text",
                "a claim",
                Sensitivity::Medium,
                actions,
                who.into(),
            )
        };
        let (a, b) = tokio::join!(claim("a"), claim("b"));
        let (a, b) = (a.expect("claimed"), b.expect("claimed"));
        let stored = [&a, &b].map(|c| matches!(c, ClaimResult::Stored(_)));
        assert!(stored[0] != stored[1], "one of them stored it");
        assert_eq!(a.reference(), b.reference());
        assert_eq!(list(s).await.len(), 1);
    }

    pub async fn a_text_that_comes_in_is_searched_and_its_secrets_kept(s: &impl SecretsService) {
        s.rotate_master_key(None, me()).await.expect("a key");
        let patterns = json!({"patterns": [
            {"pattern_id": "aws", "regex": "AKIA[0-9A-Z]{16}", "description": "AWS access key",
             "sensitivity": "high", "auto_decapsulate_for_actions": ["tool"]},
            {"pattern_id": "pat", "regex": "ghx_[A-Za-z0-9]{20,}", "description": "GitHub PAT",
             "sensitivity": "high", "auto_decapsulate_for_actions": []}
        ]});
        s.update_filter_config(config(patterns), me())
            .await
            .expect("set");
        let (one, two) = ("AKIAEXAMPLEABCDEFGH1", "ghx_ABCDEFghijklmnopqrstuvwxyz0123");
        let text = format!("send {one} and {two} to the bot, and {one} again");
        let found = s.process_incoming_text(&text, "msg-1", me()).await;
        let (filtered, refs) = found.expect("searched");
        assert_eq!(refs.len(), 2);
        assert!(!filtered.contains(one) && !filtered.contains(two));
        for r in &refs {
            assert!(filtered.contains(&format!("{{SECRET:{}:{}}}", r.uuid, r.description)));
        }
        let again = s.process_incoming_text(&text, "msg-2", me()).await;
        let ids = |refs: &[SecretReference]| -> HashSet<String> {
            refs.iter().map(|r| r.uuid.clone()).collect()
        };
        assert_eq!(ids(&again.expect("searched").1), ids(&refs));
    }

    pub async fn without_patterns_a_text_comes_back_as_it_is(s: &impl SecretsService) {
        s.rotate_master_key(None, me()).await.expect("a key");
        let found = s.process_incoming_text("nothing", "msg-1", me()).await;
        assert_eq!(found.expect("searched"), ("nothing".to_owned(), vec![]));
    }

    pub async fn a_detected_secret_keeps_the_id_and_all_that_was_said_of_it(
        s: &impl SecretsService,
    ) {
        s.rotate_master_key(None, me()).await.expect("a key");
        let (id, wanted) = (new_id(), detected("", ""));
        let kept = s
            .store_detected_secret(detected(&id, "a value"), me())
            .await;
        let Ok(ClaimResult::Stored(r)) = kept else {
            panic!("it is new: {kept:?}");
        };
        assert_eq!(r.uuid, id);
        assert_eq!(r.description, wanted.description);
        assert_eq!(r.detected_pattern, wanted.detected_pattern);
        assert_eq!(r.context_hint, wanted.context_hint);
        assert_eq!(r.sensitivity, wanted.sensitivity);
        assert_eq!(
            r.auto_decapsulate_actions,
            wanted.auto_decapsulate_for_actions
        );
        let recalled = s.recall_secret(&id, "why".into(), me(), true).await;
        let recalled = recalled.expect("recalled").expect("an answer");
        assert_eq!(recalled.value.as_deref(), Some("a value"));
        for (source, found) in [("msg-123", 1), ("msg-124", 0)] {
            let filter = SecretsListFilter {
                source_message_id: Some(source.into()),
                ..Default::default()
            };
            let listed = s.list_stored_secrets(9, filter).await.expect("a list");
            assert_eq!(listed.len(), found);
        }
    }

    pub async fn the_same_again_is_there_already(s: &impl SecretsService) {
        s.rotate_master_key(None, me()).await.expect("a key");
        let one = detected(&new_id(), "a value");
        let kept = s.store_detected_secret(one.clone(), me()).await;
        assert!(matches!(kept, Ok(ClaimResult::Stored(_))));
        let again = s.store_detected_secret(one.clone(), me()).await;
        assert!(matches!(again, Ok(ClaimResult::AlreadyClaimed(r)) if r.uuid == one.secret_uuid));
    }

    pub async fn the_same_text_under_another_id_is_the_first_one(s: &impl SecretsService) {
        s.rotate_master_key(None, me()).await.expect("a key");
        let (first, second) = (new_id(), new_id());
        for id in [&first, &second] {
            let kept = s.store_detected_secret(detected(id, "a value"), me()).await;
            assert_eq!(kept.expect("kept").reference().uuid, first);
        }
    }

    pub async fn an_id_that_has_another_text_is_refused(s: &impl SecretsService) {
        s.rotate_master_key(None, me()).await.expect("a key");
        let id = new_id();
        let kept = s.store_detected_secret(detected(&id, "one"), me()).await;
        kept.expect("kept");
        let other = s.store_detected_secret(detected(&id, "two"), me()).await;
        assert!(is_invalid(&other), "{other:?}");
        let recalled = s.recall_secret(&id, "why".into(), me(), true).await;
        let recalled = recalled.expect("recalled").expect("an answer");
        assert_eq!(recalled.value.as_deref(), Some("one"));
    }

    pub async fn an_empty_or_wrong_member_is_refused(s: &impl SecretsService) {
        s.rotate_master_key(None, me()).await.expect("a key");
        let wrong: [fn(&mut DetectedSecret); 5] = [
            |d| d.secret_uuid.clear(),
            |d| d.secret_uuid = "no uuid".into(),
            |d| d.value.clear(),
            |d| d.detected_pattern.clear(),
            |d| d.description.clear(),
        ];
        for (n, wrong) in wrong.iter().enumerate() {
            let mut one = detected(&new_id(), "a value");
            wrong(&mut one);
            let kept = s.store_detected_secret(one, me()).await;
            assert!(is_invalid(&kept), "{n}: {kept:?}");
        }
        assert!(list(s).await.is_empty());
    }

    pub async fn first_keys_at_one_time_leave_one_active(s: &impl SecretsService) {
        let key = || s.rotate_master_key(None, me());
        let keys = tokio::join!(key(), key(), key(), key());
        for key in [keys.0, keys.1, keys.2, keys.3] {
            key.expect("a key");
        }
        // two active ones would be an error here
        let sealed = s.encrypt("a probe").await.expect("sealed");
        assert_eq!(s.decrypt(&sealed).await.expect("opened"), "a probe");
        let stats = s.get_service_stats().await.expect("the statistics");
        assert_eq!(stats.rotation_count, 0);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn what_was_kept_is_there_after_the_store_was_closed() {
    let folder = tempfile::tempdir().expect("a folder");
    let address = format!("sqlite:///{}", folder.path().join("node.db").display());
    async fn first(s: &impl SecretsService) {
        s.rotate_master_key(Some(vec![7; 32]), me())
            .await
            .expect("a key");
        let id = new_id();
        s.store_detected_secret(detected(&id, "a value"), me())
            .await
            .expect("kept");
        s.store_secret("a name".into(), "another".into(), me())
            .await
            .expect("stored");
        s.update_filter_config(config(serde_json::json!({"a": 1})), me())
            .await
            .expect("set");
    }
    async fn then(s: &impl SecretsService) {
        // this process still has the key
        let read = s.retrieve_secret("a name", me()).await.expect("read");
        assert_eq!(read.as_deref(), Some("another"));
        let again = s.store_detected_secret(detected(&new_id(), "a value"), me());
        assert!(matches!(again.await, Ok(ClaimResult::AlreadyClaimed(_))));
        assert_eq!(s.get_filter_config().await.expect("a filter").version, 1);
        assert_eq!(list(s).await.len(), 2);
        let looks = s.get_access_logs(None, 9).await.expect("the looks");
        let numbers: Vec<_> = looks.iter().map(|l| l.log_id).collect();
        assert_eq!(numbers, [5, 4, 3, 2, 1]);
    }
    let engine = open(&address).await;
    with_secrets!(engine, s => first(s));
    drop(engine);
    let engine = open(&address).await;
    with_secrets!(engine, s => then(s));
}

/// **What was forgotten is in no file**: not its sealed bytes, whichever it had, and not what was said of it. The note of who
/// looked at it stays, as on SQLite, and has its pattern.
#[cfg(feature = "ceg-under-test")]
#[tokio::test(flavor = "multi_thread")]
async fn what_was_forgotten_is_in_no_file() {
    use sha2::{Digest as _, Sha256};
    let folder = tempfile::tempdir().expect("a folder");
    let address = format!("ceg://{}/store", folder.path().display());
    let engine = open(&address).await;
    let BackendDispatch::Ceg(s) = engine.backend() else {
        panic!("the new store");
    };
    s.rotate_master_key(None, me()).await.expect("a key");
    let words = ["WORDS-OF-IT", "WHERE-IT-WAS", "MESSAGE-OF-IT", "TEXT-OF-IT"];
    let one = DetectedSecret {
        description: words[0].into(),
        context_hint: Some(words[1].into()),
        source_message_id: Some(words[2].into()),
        ..detected(&new_id(), words[3])
    };
    let id = one.secret_uuid.clone();
    s.store_detected_secret(one, me()).await.expect("kept");
    // each sealed form that it has, in hex as it is written and as bytes
    let (mut marks, mut made_of_it): (Vec<Vec<u8>>, Vec<Vec<u8>>) = (vec![], vec![]);
    for change in [false, true] {
        if change {
            let key = s.rotate_master_key(None, me()).await.expect("a key");
            let done = s.reencrypt_all(key, me()).await.expect("changed");
            assert!(done.success);
        }
        let recalled = s.recall_secret(&id, "why".into(), me(), true).await;
        recalled.expect("recalled");
        let tests = s.for_tests();
        let keys = tests.fact_keys("SECRETS").await.expect("keys");
        assert_eq!(keys.len(), 1);
        let row = tests.fact("SECRETS", &keys[0]).await.expect("read");
        let row: serde_json::Value = serde_json::from_slice(&row.expect("it")).expect("JSON");
        for column in ["encrypted_value", "salt", "nonce", "content_hmac"] {
            let hex = row[column]["b"].as_str().expect("bytes");
            marks.push(hex.as_bytes().to_vec());
            marks.push(hex::decode(hex).expect("hex"));
        }
        // and what a key could be made of from its HMAC: whoever has the master key would try texts against it
        let hmac = marks.last().expect("the HMAC");
        let length = (hmac.len() as u64).to_be_bytes();
        made_of_it.push(Sha256::digest([&length[..], hmac].concat()).to_vec());
        made_of_it.push(Sha256::digest(hmac).to_vec());
    }
    let found = on_disk::found_on_disk(folder.path(), &made_of_it);
    assert!(found.is_empty(), "a key is made of an HMAC");
    let (replaced, now) = marks.split_at(8);
    assert!(
        on_disk::found_on_disk(folder.path(), replaced).is_empty(),
        "what was replaced is still there"
    );
    let held: Vec<_> = now.iter().step_by(2).cloned().collect();
    let held: Vec<_> = held
        .into_iter()
        .chain(words[..3].iter().map(|w| w.as_bytes().to_vec()))
        .collect();
    let found = on_disk::found_on_disk(folder.path(), &held);
    assert_eq!(found.len(), held.len(), "each is in one file");
    assert!(s.forget_secret(&id, me()).await.expect("forgotten"));
    marks.extend(words.iter().map(|w| w.as_bytes().to_vec()));
    marks.extend(made_of_it);
    let left = on_disk::found_on_disk(folder.path(), &marks);
    assert!(left.is_empty(), "{} are left", left.len());
    // nor in what a close writes
    drop(engine);
    drop(open(&address).await);
    let left = on_disk::found_on_disk(folder.path(), &marks);
    assert!(left.is_empty(), "{} are left after a close", left.len());
}

/// What callers said of a secret stays behind a forget, as on SQLite, and goes with the looks that the upkeep drops. Then it is in
/// no file, and the numbers of the looks go on behind those that are gone.
#[cfg(feature = "ceg-under-test")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_goes_with_the_looks_that_have_it() {
    use ciris_persist::maintenance::{ArchiveWindow, MaintenanceService as _};
    let folder = tempfile::tempdir().expect("a folder");
    let address = format!("ceg://{}/store", folder.path().display());
    let engine = open(&address).await;
    let BackendDispatch::Ceg(s) = engine.backend() else {
        panic!("the new store");
    };
    s.rotate_master_key(None, me()).await.expect("a key");
    let words = ["NAME-OF-IT", "PURPOSE-OF-IT"];
    let stored = s.store_secret(words[0].into(), "one".into(), me()).await;
    stored.expect("stored");
    let all = s.list_stored_secrets(9, Default::default()).await;
    let id = all.expect("a list")[0].uuid.clone();
    let recalled = s.recall_secret(&id, words[1].into(), me(), true).await;
    recalled.expect("recalled");
    assert!(s.forget_secret(&id, me()).await.expect("forgotten"));
    let marks: Vec<Vec<u8>> = words.iter().map(|w| w.as_bytes().to_vec()).collect();
    let left = || on_disk::found_on_disk(folder.path(), &marks).len();
    assert_eq!(left(), 2, "the log keeps both");
    let looks = s.get_access_logs(None, 99).await.expect("the looks");
    let highest = looks[0].log_id;
    assert_eq!(looks.len() as i64, highest);

    // none is 30 days old
    let kept = s.archive_expired(ArchiveWindow::SubstrateDefault).await;
    assert_eq!(kept.expect("the upkeep").total_removed, 0);
    assert_eq!(left(), 2);
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let all = ArchiveWindow::Custom { seconds: 0 };
    let gone = s.archive_expired(all).await.expect("the upkeep");
    assert_eq!(gone.per_module["secrets_access_log"], looks.len());
    assert!(s.get_access_logs(None, 99).await.expect("none").is_empty());
    assert_eq!(left(), 0, "nothing of it is in a file");

    // no number comes again, also not in a store that was closed, and not when the looks are dropped once more
    drop(engine);
    let engine = open(&address).await;
    let BackendDispatch::Ceg(s) = engine.backend() else {
        panic!("the new store");
    };
    for n in 1..4 {
        assert!(!s.forget_secret(&id, me()).await.expect("none"));
        let looks = s.get_access_logs(None, 99).await.expect("the looks");
        assert_eq!((looks.len(), looks[0].log_id), (1, highest + n));
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let gone = s.archive_expired(all).await.expect("the upkeep");
        assert_eq!(gone.total_removed, 1);
    }
    drop(engine);
    drop(open(&address).await);
    assert_eq!(left(), 0, "nor behind a close");
}

/// The same calls by chance on both stores, and on the new store against what SQLite said when the files were written.
#[cfg(feature = "ceg-under-test")]
mod by_chance {
    use super::*;
    use chrono::{DateTime, Duration, Utc};
    use ciris_persist::maintenance::sqlite::SqliteMaintenanceBackend; // AT-THE-CUT
    use ciris_persist::maintenance::{ArchiveWindow, MaintenanceService as _};
    use ciris_persist::store::ceg::{shifted, CegBackend};
    use ciris_persist::store::sqlite::SqliteBackend; // AT-THE-CUT
    use ciris_persist::store::Backend as _; // AT-THE-CUT
    use serde::Serialize;
    use serde_json::{json, Value};
    use std::sync::LazyLock;

    /// What is drawn by chance (splitmix64).
    struct Chance(u64);

    impl Chance {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }

        fn of<T: Clone>(&mut self, all: &[T]) -> T {
            all[self.below(all.len())].clone()
        }
    }

    const TEXTS: [&str; 6] = ["", "one", "two", "three", "fünf \u{1F511}", "six\nseven"];
    const NAMES: [&str; 4] = ["a", "b", "", "a longer name"];
    const PATTERNS: [&str; 4] = ["manual", "p1", "p2", "none has it"];
    const SOURCES: [&str; 3] = ["m1", "m2", ""];
    const ACTIONS: [&[&str]; 3] = [&[], &["tool"], &["tool", "speak"]];
    const IDS: [&str; 7] = [
        "10000000-0000-4000-8000-000000000001",
        "20000000-0000-4000-8000-000000000002",
        "ABCDEF00-0000-4000-8000-000000000003",
        "abcdef00-0000-4000-8000-000000000003",
        "{30000000-0000-4000-8000-000000000004}",
        "no uuid",
        "",
    ];
    const LEVELS: [Sensitivity; 4] = [
        Sensitivity::Low,
        Sensitivity::Medium,
        Sensitivity::High,
        Sensitivity::Critical,
    ];

    #[derive(Clone, Copy, Debug, Serialize)]
    enum Id {
        /// Of those that were there once: the n-th.
        Known(usize),
        Given(&'static str),
    }

    #[derive(Clone, Copy, Debug, Serialize)]
    enum At {
        Never,
        /// So many days from now.
        Day(i64),
        /// The time of the n-th in the list.
        Of(usize),
        First,
        Last,
    }

    #[derive(Clone, Debug, Serialize)]
    enum Step {
        Store(&'static str, &'static str),
        Retrieve(&'static str),
        Recall(Id, bool),
        List(usize, Box<(SecretsListFilter, At, At)>),
        Forget(Id),
        Encrypt(&'static str),
        Decrypt(usize),
        DecryptText(&'static str),
        Filter(&'static str, u8),
        Looks(Option<Id>, usize),
        Rotate(Option<usize>),
        Reencrypt(Option<usize>),
        Healthy,
        Test,
        ToHardware,
        Claim(&'static str, &'static str, Sensitivity, usize),
        Detected(Box<DetectedSecret>),
        Incoming(&'static str),
    }

    fn step(c: &mut Chance, held: usize) -> Step {
        let id = |c: &mut Chance| match c.below(3) {
            0 => Id::Given(c.of(&IDS)),
            _ => Id::Known(c.below(1000)),
        };
        let at = |c: &mut Chance| match c.below(9) {
            0..=3 => At::Never,
            4 => At::Day(c.below(5) as i64 - 2),
            5 | 6 => At::Of(c.below(8)),
            7 => At::First,
            _ => At::Last,
        };
        // few enough that a change of the key does not take all the time
        if held > 9 {
            return Step::Forget(Id::Known(c.below(1000)));
        }
        match c.below(100) {
            0..=5 => Step::Store(c.of(&NAMES), c.of(&TEXTS)),
            6..=9 => Step::Retrieve(c.of(&NAMES)),
            10..=18 => Step::Recall(id(c), c.below(3) == 0),
            19..=39 => {
                let filter = SecretsListFilter {
                    sensitivity: (c.below(3) == 0).then(|| c.of(&LEVELS)),
                    pattern: (c.below(3) == 0).then(|| c.of(&PATTERNS).to_owned()),
                    source_message_id: (c.below(4) == 0).then(|| c.of(&SOURCES).to_owned()),
                    created_after: None,
                    created_before: None,
                };
                let limit = c.of(&[0, 1, 2, 5, 100, 20_000]);
                Step::List(limit, Box::new((filter, at(c), at(c))))
            }
            40..=51 => Step::Forget(id(c)),
            52 | 53 => Step::Encrypt(c.of(&TEXTS)),
            54..=56 => Step::Decrypt(c.below(1000)),
            57 | 58 => Step::DecryptText(c.of(&["", "no base64!", "AAAA", "QUJD"])),
            59..=63 => Step::Filter(c.of(&["global", "other", ""]), c.below(3) as u8),
            64..=71 => Step::Looks(
                (c.below(2) == 0).then(|| id(c)),
                c.of(&[0, 1, 3, 100, 20_000]),
            ),
            72..=74 => Step::Rotate(match c.below(4) {
                0 => Some(c.of(&[0, 31, 33])),
                1 => Some(32),
                _ => None,
            }),
            75..=77 => Step::Reencrypt((c.below(8) != 0).then(|| c.below(1000))),
            78 | 79 => Step::Healthy,
            80 | 81 => Step::Test,
            82..=88 => Step::Claim(
                c.of(&TEXTS),
                c.of(&NAMES),
                c.of(&LEVELS),
                c.below(ACTIONS.len()),
            ),
            89..=97 => {
                let secret = DetectedSecret {
                    secret_uuid: c.of(&IDS).into(),
                    value: c.of(&TEXTS).into(),
                    description: c.of(&NAMES).into(),
                    sensitivity: c.of(&LEVELS),
                    detected_pattern: c.of(&["p1", "p2", "p1", ""]).into(),
                    context_hint: (c.below(2) == 0).then(|| "a hint".into()),
                    source_message_id: (c.below(2) == 0).then(|| c.of(&SOURCES).into()),
                    auto_decapsulate_for_actions: words(c.below(ACTIONS.len())),
                    manual_access_only: c.below(2) == 0,
                };
                Step::Detected(Box::new(secret))
            }
            _ => Step::Incoming(c.of(&["one and two", "nothing of it"])),
        }
    }

    fn words(n: usize) -> Vec<String> {
        ACTIONS[n].iter().map(|a| (*a).to_owned()).collect()
    }

    /// One of the two stores, with what it has drawn for itself. Where the one has its n-th id or key, the other has its n-th.
    struct Side<'a, S> {
        s: &'a S,
        ids: Vec<String>,
        keys: Vec<MasterKeyRef>,
        sealed: Vec<String>,
        /// Every id in an answer, in the order in which they came.
        seen: Vec<String>,
        /// How many changes of the key there were. On SQLite a change ends the knowing-again and here it does not, so behind each one other texts come.
        changes: usize,
    }

    /// The kind of an error, or the answer, as JSON.
    fn said<T: Serialize>(answer: Result<T, SecretsError>) -> String {
        match answer {
            Ok(it) => serde_json::to_string(&it).expect("an answer is JSON"),
            Err(e) => json!({ "error": e.kind() }).to_string(),
        }
    }

    /// Whether the claim stored it, and the secret.
    fn claimed(claim: ClaimResult<SecretReference>) -> (bool, SecretReference) {
        (
            matches!(claim, ClaimResult::Stored(_)),
            claim.reference().clone(),
        )
    }

    impl<'a, S: SecretsService> Side<'a, S> {
        fn new(s: &'a S) -> Self {
            Self {
                s,
                ids: vec![],
                keys: vec![],
                sealed: vec![],
                seen: vec![],
                changes: 0,
            }
        }

        /// This text as it is after so many changes.
        fn text(&self, text: &str) -> String {
            match self.changes {
                0 => text.to_owned(),
                n => format!("{text}{n}"),
            }
        }

        /// The key of this step.
        fn key(&self, n: Option<usize>) -> MasterKeyRef {
            let key = n.and_then(|n| self.keys.get(n % self.keys.len().max(1)).cloned());
            key.unwrap_or(MasterKeyRef::Software {
                handle: "no key".into(),
            })
        }

        fn id(&self, id: Id) -> String {
            match id {
                Id::Given(id) => id.to_owned(),
                Id::Known(_) if self.ids.is_empty() => Uuid::nil().to_string(),
                Id::Known(n) => self.ids[n % self.ids.len()].clone(),
            }
        }

        fn time(at: At, now: DateTime<Utc>, all: &[SecretReference]) -> Option<DateTime<Utc>> {
            match at {
                At::Never => None,
                At::Day(days) => Some(now + Duration::days(days)),
                At::Of(n) => all.get(n).map(|r| r.created_at),
                At::First => Some(DateTime::<Utc>::MIN_UTC),
                At::Last => Some(DateTime::<Utc>::MAX_UTC),
            }
        }

        async fn all(&self) -> Vec<SecretReference> {
            let all = self.s.list_stored_secrets(10_000, Default::default());
            all.await.expect("a list")
        }

        /// One call, and what it said.
        async fn takes(&mut self, step: &Step, now: DateTime<Utc>) -> Value {
            let s = self.s;
            let answer = match step {
                Step::Store(name, text) => {
                    said(s.store_secret((*name).into(), (*text).into(), me()).await)
                }
                Step::Retrieve(name) => said(s.retrieve_secret(name, me()).await),
                Step::Recall(id, decrypt) => {
                    let id = self.id(*id);
                    said(s.recall_secret(&id, "why".into(), me(), *decrypt).await)
                }
                Step::List(limit, filter) => {
                    let (mut filter, after, before) = (**filter).clone();
                    let all = self.all().await;
                    filter.created_after = Self::time(after, now, &all);
                    filter.created_before = Self::time(before, now, &all);
                    said(s.list_stored_secrets(*limit, filter).await)
                }
                Step::Forget(id) => said(s.forget_secret(&self.id(*id), me()).await),
                Step::Encrypt(text) => {
                    let sealed = s.encrypt(text).await;
                    let length = sealed.as_ref().map_or(0, String::len);
                    let answer = said(sealed.as_ref().map(|_| length).map_err(again));
                    self.sealed.extend(sealed);
                    answer
                }
                Step::Decrypt(n) => match self.sealed.len() {
                    0 => said(Ok("nothing was sealed")),
                    len => said(s.decrypt(&self.sealed[n % len]).await),
                },
                Step::DecryptText(text) => said(s.decrypt(text).await),
                Step::Filter(id, value) => {
                    let new_config = match value {
                        0 => serde_json::json!({}),
                        1 => serde_json::json!({"patterns": []}),
                        _ => serde_json::json!({"patterns": [
                            {"regex": r"(one|two)\d*", "description": "a number"}]}),
                    };
                    let set = FilterUpdateRequest {
                        config_id: (*id).into(),
                        new_config,
                    };
                    said(s.update_filter_config(set, me()).await)
                }
                Step::Looks(id, limit) => {
                    let id = id.map(|id| self.id(id));
                    said(s.get_access_logs(id.as_deref(), *limit).await)
                }
                Step::Rotate(given) => {
                    let given = given.map(|len| vec![9; len]);
                    let key = s.rotate_master_key(given, me()).await;
                    let answer = said(key.as_ref().map(|_| ()).map_err(again));
                    self.keys.extend(key);
                    answer
                }
                Step::Reencrypt(n) => {
                    let done = s.reencrypt_all(self.key(*n), me()).await;
                    self.changes += usize::from(done.as_ref().is_ok_and(|d| d.success));
                    said(done.map(|d| (d.success, d.secrets_reencrypted, d.failures)))
                }
                Step::Healthy => said(s.is_healthy().await),
                Step::Test => said(s.test_encryption().await),
                // whether there is a seal is the machine's, so this is in no file, and comes last
                Step::ToHardware => said(s.migrate_to_hardware_key(me()).await.map(|_| ())),
                Step::Claim(text, name, level, actions) => {
                    let text = self.text(text);
                    let claim = s.try_claim_secret(&text, name, *level, words(*actions), me());
                    said(claim.await.map(claimed))
                }
                Step::Detected(secret) => {
                    let mut secret = (**secret).clone();
                    if !secret.value.is_empty() {
                        secret.value = self.text(&secret.value);
                    }
                    said(s.store_detected_secret(secret, me()).await.map(claimed))
                }
                Step::Incoming(text) => {
                    let text = text.replace("one", &self.text("one"));
                    let text = text.replace("two", &self.text("two"));
                    said(s.process_incoming_text(&text, "m", me()).await)
                }
            };
            for r in self.all().await.iter().rev() {
                if !self.ids.contains(&r.uuid) {
                    self.ids.push(r.uuid.clone());
                }
            }
            self.same(&answer)
        }

        /// What the store holds, as the trait shows it.
        async fn holds(&mut self) -> Value {
            let s = self.s;
            let all = [
                said(s.list_stored_secrets(10_000, Default::default()).await),
                said(s.get_access_logs(None, 4).await),
                said(s.get_service_stats().await),
                said(s.get_filter_config().await),
            ];
            self.same(&format!("[{}]", all.join(",")))
        }

        /// Without what each store draws for itself: an id is its number, and a time is one.
        fn same(&mut self, text: &str) -> Value {
            static ID: LazyLock<regex::Regex> = LazyLock::new(|| {
                let id = r"(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";
                regex::Regex::new(id).expect("a pattern")
            });
            static TIME: LazyLock<regex::Regex> = LazyLock::new(|| {
                let time = r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z";
                regex::Regex::new(time).expect("a pattern")
            });
            // SQLite names the id in this error, and the new store names none. AT-THE-CUT: the files have it without
            static TAKEN: LazyLock<regex::Regex> =
                LazyLock::new(|| regex::Regex::new(r"secret_uuid \S+ already").expect("a pattern"));
            let text = TAKEN.replace_all(text, "secret_uuid already");
            let text = ID.replace_all(&text, |of: &regex::Captures| {
                let id = of[0].to_lowercase();
                let n = self.seen.iter().position(|s| *s == id);
                let n = n.unwrap_or_else(|| {
                    self.seen.push(id);
                    self.seen.len() - 1
                });
                format!("#{n}")
            });
            serde_json::from_str(&TIME.replace_all(&text, "TIME")).expect("it is JSON still")
        }
    }

    /// An error once more, for only its kind counts.
    fn again(e: &SecretsError) -> SecretsError {
        match e {
            SecretsError::InvalidArgument(_) => SecretsError::InvalidArgument(String::new()),
            SecretsError::Crypto(_) => SecretsError::Crypto(String::new()),
            SecretsError::Backend(_) => SecretsError::Backend(String::new()),
            other => SecretsError::Internal(other.kind().into()),
        }
    }

    /// The file of the seed has for each step what the call said and what the store held behind it, and the same of each upkeep.
    async fn both(seed: u64) {
        const STEPS: usize = 500;
        const UPKEEP: usize = 97;
        // AT-THE-CUT
        let sqlite = SqliteBackend::open_in_memory().await.expect("a store");
        sqlite.run_migrations().await.expect("migrated");
        let (their_upkeep, conn) = (
            SqliteMaintenanceBackend::new(sqlite.conn_handle()),
            sqlite.conn_handle(),
        );
        let sqlite = SqliteSecretsBackend::new(sqlite.conn_handle());
        let mut theirs = Side::new(&sqlite); // AT-THE-CUT, to here
        let ceg = CegBackend::open_in_memory().await.expect("a store");
        let mut ours = Side::new(&ceg);
        let mut c = Chance(shifted(seed));
        // with SHIFT the calls are others, and no file has those
        let asks = 2 * (STEPS + STEPS / UPKEEP);
        let mut kept =
            (shifted(seed) == seed).then(|| answers::Answers::open("secrets", seed, asks));
        let mut asked = 0;
        let mut check = |call: &Value, wanted: &Value, is: &Value| {
            if let Some(kept) = &mut kept {
                kept.check(asked, call, wanted, is);
            }
            asked += 1;
        };
        let mut held = 0;
        let (mut met, mut most) = (std::collections::BTreeMap::<String, usize>::new(), 0);
        for n in 0..STEPS {
            // a key is there early, for without one little can happen
            let step = match n {
                5 => Step::Rotate(None),
                // this one comes seldom
                40 => Step::Test,
                _ => step(&mut c, held),
            };
            let now = Utc::now();
            // AT-THE-CUT
            let changes = theirs.changes;
            let wanted = theirs.takes(&step, now).await;
            if let (Step::Reencrypt(key), true) = (&step, theirs.changes > changes) {
                // there a change puts the keys that wait away too, and leaves the one it goes back to put away
                let back = "UPDATE cirislens_secrets_master_key_meta SET deactivated_at = NULL, rotated_to = NULL \
                            WHERE activated_at IS NULL OR key_ref = ?1";
                let MasterKeyRef::Software { handle } = theirs.key(*key) else {
                    panic!("no key of this store is a sealed one");
                };
                conn.lock().execute(back, [handle]).expect("put back");
            } // AT-THE-CUT, to here
            let is = ours.takes(&step, now).await;
            check(&json!(step), &wanted, &is);
            assert_eq!(is, wanted, "seed {seed}, step {n}: {step:?}"); // AT-THE-CUT
            let (wanted, is) = (theirs.holds().await, ours.holds().await); // AT-THE-CUT: `wanted` is the file's
            check(&json!([step, "behind it"]), &wanted, &is);
            assert_eq!(is, wanted, "seed {seed}, behind step {n}: {step:?}"); // AT-THE-CUT
            held = ours.all().await.len();
            if n % UPKEEP == UPKEEP - 1 {
                // every look goes on both, and the numbers go on
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                let all = ArchiveWindow::Custom { seconds: 0 };
                let wanted = their_upkeep.archive_expired(all).await.expect("the upkeep"); // AT-THE-CUT
                let is = ceg.archive_expired(all).await.expect("the upkeep");
                let looks = "secrets_access_log";
                let (wanted, is) = (json!(wanted.per_module[looks]), json!(is.per_module[looks]));
                check(&json!("the upkeep"), &wanted, &is);
                assert_eq!(is, wanted); // AT-THE-CUT
                assert!(is.as_u64() > Some(0));
                let (wanted, is) = (theirs.holds().await, ours.holds().await); // AT-THE-CUT
                check(&json!("behind the upkeep"), &wanted, &is);
                assert_eq!(is, wanted, "seed {seed}, behind the upkeep at {n}");
                // AT-THE-CUT
            }
            most = most.max(held);
            let name = format!("{step:?}");
            let name = name.split(['(', ' ']).next().unwrap_or_default();
            *met.entry(name.to_owned()).or_default() += 1;
        }
        if let Some(kept) = kept {
            kept.finish();
        }
        println!("seed {seed}: {met:?}, {most} secrets at the most");
        // each kind of call was made, and there was something to ask for
        assert_eq!(met.len(), 17, "{met:?}");
        assert!(most > 4 && ours.keys.len() > 2);

        let (step, now) = (Step::ToHardware, Utc::now());
        let before = ours.holds().await;
        let wanted = theirs.takes(&step, now).await; // AT-THE-CUT
        let is = ours.takes(&step, now).await;
        assert_eq!(is, wanted, "seed {seed}, to a sealed key"); // AT-THE-CUT
        let behind = ours.holds().await;
        assert_eq!(behind, theirs.holds().await, "seed {seed}, behind it"); // AT-THE-CUT
        if is != Value::Null {
            // without a seal it is refused, and nothing is another
            assert_eq!(is, json!({ "error": "secrets_hw_unavailable" }));
            assert_eq!(behind, before, "seed {seed}");
        }
    }

    macro_rules! seeds {
        ($($name:ident $seed:literal;)*) => {$(
            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn $name() {
                both($seed).await;
            }
        )*};
    }
    seeds! {
        both_stores_answer_the_same_1 1;
        both_stores_answer_the_same_2 2;
        both_stores_answer_the_same_3 3;
        both_stores_answer_the_same_4 4;
        both_stores_answer_the_same_5 5;
        both_stores_answer_the_same_6 6;
        both_stores_answer_the_same_7 7;
        both_stores_answer_the_same_8 8;
        both_stores_answer_the_same_9 9;
        both_stores_answer_the_same_10 10;
        both_stores_answer_the_same_11 11;
        both_stores_answer_the_same_12 12;
        both_stores_answer_the_same_13 13;
        both_stores_answer_the_same_14 14;
        both_stores_answer_the_same_15 15;
        both_stores_answer_the_same_16 16;
        both_stores_answer_the_same_17 17;
        both_stores_answer_the_same_18 18;
    }
}
