//! The two keys a device makes for itself, where one is lost or cannot be read (CIRISPersist#1389, `design/ceg-store/STEP2.md`):
//! **nothing is made in its place until the host decides.** It puts the old one back or orders new ones. Each case is run for a
//! record that is lost and for one that is there and cannot be read.
#![cfg(feature = "ceg-under-test")]

use ciris_persist::federation::at_rest_cascade::ContentMasterRow;
use ciris_persist::federation::{BlobError, BlobStorage as _};
use ciris_persist::store::ceg::{for_tests, CegBackend, HowMissing, Signal};
use std::path::Path;

const MASTER: &str = "the content master";
const KEM: &str = "the content KEM identity";
/// Where the first record of each is.
const FIRST: &[u8] = &[0];
/// What stands in the record of each and in no other.
const IN_MASTER: &[u8] = b"content-at-rest master";
const IN_PAIR: &[u8] = b"x25519_sealed";

#[derive(PartialEq)]
struct Keys {
    master: [u8; 32],
    public: String,
}

/// Both, made if this device never had them; the pair opens.
async fn keys(ceg: &CegBackend) -> Result<Keys, BlobError> {
    let master = ceg.load_or_init_content_master().await?;
    let pair = ceg.load_or_init_content_kem_identity().await?;
    ceg.load_content_kem_private_halves().await?;
    Ok(Keys {
        master,
        public: pair.x25519_pubkey_b64,
    })
}

async fn open(folder: &Path) -> CegBackend {
    CegBackend::open(folder).await.expect("it opens")
}

fn heard(ceg: &CegBackend) -> Vec<Signal> {
    let mut signals = ceg.signals();
    std::iter::from_fn(|| signals.try_recv().ok()).collect()
}

/// Which keys are missing, and whether the record is there.
fn missing(ceg: &CegBackend) -> Vec<(&'static str, bool)> {
    let news = ceg.news();
    assert!(news.keys_missing.is_empty() || !news.is_well());
    let is_there = |how: &HowMissing| !matches!(how, HowMissing::NotFound);
    let all = news.keys_missing.iter();
    all.map(|m| (m.what, is_there(&m.how))).collect()
}

/// The keys that were ordered, and whether an older one is there and can be read.
fn new_keys(ceg: &CegBackend) -> Vec<(&'static str, bool)> {
    let news = ceg.news();
    let new = news.new_keys.iter();
    new.map(|k| (k.what, k.old_is_there)).collect()
}

/// Turn a byte over in each record that has this text, in the files of the facts. The index stays. Twice, and all is as before.
fn turn_over(folder: &Path, text: &[u8]) {
    let mut places = 0;
    for file in std::fs::read_dir(folder).unwrap() {
        let file = file.unwrap();
        if !file.file_name().to_string_lossy().starts_with("own-") {
            continue;
        }
        let mut bytes = std::fs::read(file.path()).unwrap();
        for at in 0..bytes.len().saturating_sub(text.len()) {
            // the first byte is the one that is turned
            if bytes[at + 1..].starts_with(&text[1..]) && bytes[at] & !1 == text[0] & !1 {
                bytes[at] ^= 1;
                places += 1;
            }
        }
        std::fs::write(file.path(), bytes).unwrap();
    }
    assert!(places > 0, "no such record");
}

struct Before {
    keys: Keys,
    row: ContentMasterRow,
    folder: tempfile::TempDir,
}

/// A store with both keys, then without the master, the pair, or both.
async fn without(how: &str, master: bool, pair: bool) -> Before {
    let folder = tempfile::tempdir().unwrap();
    let ceg = open(folder.path()).await;
    let keys = keys(&ceg).await.expect("the first ones are made");
    let row = ceg.load_or_init_content_master_row().await.unwrap();
    // something comes after them, as on every node. The very last commit would look like a write that was cut
    let t = ceg.for_tests();
    t.put_fact("DEVICE", b"later", b"{\"later\":1}")
        .await
        .unwrap();
    assert!(ceg.news().is_well());
    let hit = [
        ("CONTENT_MASTER", IN_MASTER, master),
        ("CONTENT_KEM", IN_PAIR, pair),
    ];
    let hit = hit.into_iter().filter(|(.., hit)| *hit);
    if how == "lost" {
        for (space, ..) in hit {
            t.delete_fact(space, FIRST).await.unwrap();
        }
        drop(ceg);
        for_tests::say_facts_were_lost(folder.path()).unwrap();
    } else {
        drop(ceg);
        hit.for_each(|(_, text, _)| turn_over(folder.path(), text));
    }
    Before { keys, row, folder }
}

/// Is it the hardware's? Then the record alone is written anew and no key is ever missing for long.
fn of_the_hardware(b: &Before) -> bool {
    b.row.key_kind == "hardware"
}

#[tokio::test]
async fn nothing_is_made_until_the_host_orders_it() {
    for how in ["lost", "damaged"] {
        let b = without(how, true, true).await;
        if of_the_hardware(&b) {
            return;
        }
        let folder = b.folder.path();
        let damaged = how == "damaged";
        let ceg = open(folder).await;
        // the host hears of them before anything is asked, and before all else but the open itself
        let first = heard(&ceg);
        let first = first
            .iter()
            .filter(|s| !matches!(s, Signal::AtOpen { .. } | Signal::Damaged { .. }));
        let both = [MASTER, KEM].map(|what| Signal::KeyMissing { what });
        assert_eq!(first.copied().collect::<Vec<_>>(), both, "{how}");
        assert_eq!(missing(&ceg), [(MASTER, damaged), (KEM, damaged)]);
        for _ in 0..2 {
            let why = keys(&ceg).await.err().expect("an error");
            assert_eq!(why.kind(), "blob_content_key_missing", "{how}: {why}");
            let said = why.to_string();
            assert!(said.contains("Engine::make_new_content_keys"), "{said}");
        }
        let t = ceg.for_tests();
        for space in ["CONTENT_MASTER", "CONTENT_KEM"] {
            let there = t.fact_keys(space).await.unwrap().len();
            assert_eq!(there, usize::from(damaged), "{how}: {space}: none is made");
        }

        // the host orders them
        let made = ceg.make_new_content_keys().await.expect("ordered");
        assert_eq!(made, [MASTER, KEM]);
        let new = keys(&ceg).await.expect("they are there");
        assert!(new.master != b.keys.master && new.public != b.keys.public);
        assert_eq!(missing(&ceg), []);
        assert_eq!(new_keys(&ceg), [(MASTER, false), (KEM, false)]);
        let again = ceg.make_new_content_keys().await;
        assert!(matches!(again, Err(BlobError::InvalidArgument(_))), "once");
        drop(ceg);
        let ceg = open(folder).await;
        for what in [MASTER, KEM] {
            assert!(heard(&ceg).contains(&Signal::NewKey { what }), "{how}");
        }
        assert_eq!(missing(&ceg), []);
        assert!(keys(&ceg).await.unwrap() == new, "{how}: and stay");
        // the old one is brought back: it lies beside the new one, which still counts
        assert!(!ceg.bring_back_content_master(&b.row).await.unwrap());
        assert!(keys(&ceg).await.unwrap() == new);
        assert!(ceg.news().new_keys[0].old_is_there);
    }
}

#[tokio::test]
async fn with_the_old_master_back_all_is_as_before() {
    for how in ["lost", "damaged"] {
        let b = without(how, true, false).await;
        if of_the_hardware(&b) {
            return;
        }
        let ceg = open(b.folder.path()).await;
        assert_eq!(missing(&ceg), [(MASTER, how == "damaged")]);
        let other = CegBackend::open_in_memory().await.unwrap();
        let other = other.load_or_init_content_master_row().await.unwrap();
        let said = ceg.bring_back_content_master(&other).await;
        assert!(matches!(said, Err(BlobError::InvalidArgument(_))), "{how}");
        for _ in 0..2 {
            assert!(ceg.bring_back_content_master(&b.row).await.unwrap());
            assert!(keys(&ceg).await.unwrap() == b.keys, "{how}");
            assert_eq!((missing(&ceg), new_keys(&ceg)), (vec![], vec![]));
        }
        drop(ceg);
        let ceg = open(b.folder.path()).await;
        assert!(keys(&ceg).await.unwrap() == b.keys, "{how}: after an open");
        assert_eq!(missing(&ceg), []);
    }
}

/// Only the master is missing, or only the pair. What is there is left; but a pair that a new master does not open is of no use.
#[tokio::test]
async fn a_key_that_is_there_is_left_as_it_is() {
    for how in ["lost", "damaged"] {
        let b = without(how, false, true).await;
        let ceg = open(b.folder.path()).await;
        assert_eq!(missing(&ceg), [(KEM, how == "damaged")]);
        assert!(keys(&ceg).await.is_err());
        assert!(ceg.load_or_init_content_master().await.unwrap() == b.keys.master);
        assert_eq!(ceg.make_new_content_keys().await.unwrap(), [KEM]);
        let after = keys(&ceg).await.unwrap();
        assert!(after.master == b.keys.master && after.public != b.keys.public);

        let b = without(how, true, false).await;
        if of_the_hardware(&b) {
            return;
        }
        let ceg = open(b.folder.path()).await;
        assert_eq!(ceg.make_new_content_keys().await.unwrap(), [MASTER, KEM]);
        assert!(keys(&ceg).await.unwrap().public != b.keys.public);
        assert_eq!(new_keys(&ceg), [(MASTER, false), (KEM, true)]);
    }
}

/// Facts were lost and the keys are there: they are used. A device that never had one, on a store that lost facts, cannot know
/// that, and asks; on a whole store it makes them.
#[tokio::test]
async fn what_is_there_is_not_missing() {
    let b = without("lost", false, false).await;
    let ceg = open(b.folder.path()).await;
    assert!(keys(&ceg).await.unwrap() == b.keys);
    assert_eq!(missing(&ceg), []);

    let folder = tempfile::tempdir().unwrap();
    drop(open(folder.path()).await);
    for_tests::say_facts_were_lost(folder.path()).unwrap();
    let ceg = open(folder.path()).await;
    assert_eq!(missing(&ceg), [(MASTER, false), (KEM, false)]);
    let never = ceg.load_or_init_content_master().await;
    if never.is_ok() {
        return; // the hardware's
    }
    assert_eq!(ceg.make_new_content_keys().await.unwrap(), [MASTER, KEM]);
    keys(&ceg).await.unwrap();
}

/// A fault made the old record unreadable for one open, the host ordered new keys, and now the old one reads whole again.
#[tokio::test]
async fn an_old_key_that_reads_again_is_said_and_does_not_count() {
    let b = without("damaged", true, true).await;
    if of_the_hardware(&b) {
        return;
    }
    let ceg = open(b.folder.path()).await;
    ceg.make_new_content_keys().await.unwrap();
    let new = keys(&ceg).await.unwrap();
    drop(ceg);
    for text in [IN_MASTER, IN_PAIR] {
        // the new records have this text too, and are left alone: only the first is turned back
        turn_the_first(b.folder.path(), text);
    }
    for _ in 0..2 {
        let ceg = open(b.folder.path()).await;
        assert_eq!(new_keys(&ceg), [(MASTER, true), (KEM, true)]);
        assert!(keys(&ceg).await.unwrap() == new);
    }
}

fn turn_the_first(folder: &Path, text: &[u8]) {
    let file = folder.join("own-00000001");
    let mut bytes = std::fs::read(&file).unwrap();
    let turned = [&[text[0] ^ 1], &text[1..]].concat();
    let at = bytes.windows(text.len()).position(|w| w == turned);
    bytes[at.expect("the one that was turned")] ^= 1;
    std::fs::write(file, bytes).unwrap();
}

/// Two losses, and the clock goes back between them. The key that was ordered last counts, also when the one before it is restored:
/// what was sealed since is sealed under the last.
#[cfg(feature = "test-anchor")]
#[tokio::test]
async fn the_newest_key_counts_whatever_the_clock_says() {
    use ciris_persist::federation::edition2::genesis::import_baked_genesis;
    use ciris_persist::host::clock::{install, uninstall, Clock};
    struct Early;
    impl Clock for Early {
        fn now(&self) -> chrono::DateTime<chrono::Utc> {
            chrono::Utc::now() - chrono::Duration::hours(5)
        }
        fn monotonic(&self) -> std::time::Duration {
            std::time::Duration::ZERO
        }
    }
    let b = without("lost", true, true).await;
    if of_the_hardware(&b) {
        return;
    }
    let ceg = open(b.folder.path()).await;
    ceg.make_new_content_keys().await.unwrap();
    // the node takes something in
    import_baked_genesis(&ceg).await.expect("statements");
    let t = ceg.for_tests();
    let at = t.fact_keys("CONTENT_MASTER").await.unwrap().remove(0);
    let value = t.fact("CONTENT_MASTER", &at).await.unwrap().unwrap();
    t.delete_fact("CONTENT_MASTER", &at).await.unwrap();
    install(std::sync::Arc::new(Early));
    let third = ceg.make_new_content_keys().await;
    uninstall();
    assert_eq!(third.unwrap(), [MASTER, KEM]);
    let third = ceg.load_or_init_content_master().await.unwrap();
    t.put_fact("CONTENT_MASTER", &at, &value).await.unwrap();
    assert_eq!(t.fact_keys("CONTENT_MASTER").await.unwrap().len(), 2);
    assert!(ceg.load_or_init_content_master().await.unwrap() == third);
    drop(ceg);
    let ceg = open(b.folder.path()).await;
    assert!(ceg.load_or_init_content_master().await.unwrap() == third);
}

/// What there is to judge by: was only the key hit, or what lies around it too, or the whole file of facts?
#[tokio::test]
async fn the_evidence_tells_one_record_from_a_place_on_the_disk() {
    // the key alone
    let b = without("damaged", true, false).await;
    if of_the_hardware(&b) {
        return;
    }
    let ceg = open(b.folder.path()).await;
    let said = ceg.evidence_of_missing_keys().await.unwrap().expect("some");
    assert!(matches!(
        &said.missing[0].how,
        HowMissing::CannotBeRead { file, .. } if file.starts_with("own-")
    ));
    assert!(!said.records_lost && said.whole >= 2, "{said:?}");
    assert_eq!((said.damaged.len(), said.damaged_in_the_same_file), (0, 0));
    drop(ceg);
    // and what lies in the same file
    turn_over(b.folder.path(), b"{\"later\":");
    let ceg = open(b.folder.path()).await;
    let said = ceg.evidence_of_missing_keys().await.unwrap().expect("some");
    assert_eq!((said.damaged.len(), said.damaged_in_the_same_file), (1, 1));
    assert_eq!(said.damaged[0].0, "DEVICE");
    // a record that is written anew is not named as damaged any more
    let named = || ceg.news().damaged.iter().any(|d| d.kind == "DEVICE");
    assert!(named());
    let t = ceg.for_tests();
    t.put_fact("DEVICE", b"later", b"{\"later\":2}")
        .await
        .unwrap();
    assert!(!named());
    // whole commits behind the damage. **Without them the store takes all of it for a write that was cut off, says nothing, and
    // this node makes new keys unasked** (`STEP2.md`, "what it cannot tell of")
    for n in 0..40_u8 {
        t.put_fact("DEVICE", &[n; 32], &[n; 100]).await.unwrap();
    }
    drop(ceg);
    // most of the file, and the index with it
    let file = b.folder.path().join("own-00000001");
    let mut bytes = std::fs::read(&file).unwrap();
    let used = bytes.iter().rposition(|b| *b != 0).unwrap();
    bytes[used / 50..used * 60 / 100].fill(0);
    std::fs::write(&file, bytes).unwrap();
    std::fs::remove_file(b.folder.path().join("index")).unwrap();
    let ceg = open(b.folder.path()).await;
    let said = ceg.evidence_of_missing_keys().await.unwrap().expect("some");
    assert!(said.records_lost, "{said:?}");
    assert_eq!(said.missing[0].how, HowMissing::NotFound);
    let hole = &ceg.news().damage_at_open[0];
    let between = hole.between;
    assert!(
        between.after.is_some(),
        "whole commits are behind it: {hole:?}"
    );
    // nothing is missing
    let ceg = CegBackend::open_in_memory().await.unwrap();
    assert_eq!(ceg.evidence_of_missing_keys().await.unwrap(), None);
}

/// The kept state of rooms (`Engine::open_mls_state`) is a file of its own and not in this store. Without its master, or with another
/// one, its open says which it is, and never "there is no such room"; and no byte of the file changes.
#[cfg(feature = "encrypted-kv")]
#[tokio::test]
async fn the_state_of_rooms_says_why_it_does_not_open() {
    use ciris_persist::encrypted_kv::EncryptedKVStore as _;
    use ciris_persist::encrypted_kv::KVError;
    use ciris_persist::{signing::LocalSigner, BackendDispatch, Engine};
    let open = |address: String| async move {
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x62; 32]);
        let signer = LocalSigner::from_parts(key, "ceg-lost-keys".into(), None, None);
        Engine::with_signer(std::sync::Arc::new(signer), &address)
            .await
            .expect("an engine")
    };
    for (how, back) in [
        ("lost", true),
        ("damaged", true),
        ("lost", false),
        ("damaged", false),
    ] {
        let folder = tempfile::tempdir().unwrap();
        let store = folder.path().join("store");
        let address = format!("ceg://{}", store.display());
        let rooms = folder.path().join("rooms.db");
        let engine = open(address.clone()).await;
        let (kept, _) = engine.open_mls_state(&rooms).await.expect("made");
        kept.put("mls", b"group", b"epoch").await.unwrap();
        drop(kept);
        let BackendDispatch::Ceg(ceg) = engine.backend() else {
            panic!("not the CEG store")
        };
        let row = ceg.load_or_init_content_master_row().await.unwrap();
        if row.key_kind == "hardware" {
            return;
        }
        let t = ceg.for_tests();
        t.put_fact("DEVICE", b"later", b"{}").await.unwrap();
        if how == "lost" {
            t.delete_fact("CONTENT_MASTER", FIRST).await.unwrap();
        }
        drop(engine);
        match how {
            "lost" => for_tests::say_facts_were_lost(&store).unwrap(),
            _ => turn_over(&store, IN_MASTER),
        }
        let engine = open(address).await;
        let whole = std::fs::read(&rooms).expect("the file");
        let untouched = || std::fs::read(&rooms).expect("the file") == whole;
        let why = engine.open_mls_state(&rooms).await.err().expect("refused");
        assert!(matches!(why, KVError::ContentKeyMissing(_)), "{how}: {why}");
        assert!(std::error::Error::source(&why).is_some() && untouched());
        if back {
            assert!(engine.bring_back_content_master(&row).await.unwrap());
            let (kept, _) = engine.open_mls_state(&rooms).await.expect("the old key");
            let group = kept.get("mls", b"group").await.unwrap();
            assert_eq!(group.as_deref(), Some(&b"epoch"[..]), "{how}");
            continue;
        }
        engine.make_new_content_keys().await.expect("ordered");
        let why = engine.open_mls_state(&rooms).await.err().expect("refused");
        let KVError::ContentMasterMadeAnew { source, made, .. } = &why else {
            panic!("{how}: it says why: {why}")
        };
        assert!(matches!(
            **source,
            KVError::WrongPassphrase | KVError::HardwareCustodyUnavailable(_)
        ));
        assert_eq!(engine.store_news().unwrap().new_keys[0].made, *made);
        assert!(untouched());
        let other = folder.path().join("new.db");
        engine.open_mls_state(&other).await.expect("a new file");
        // the old master is brought back beside the new one: each file opens with its own
        assert!(!engine.bring_back_content_master(&row).await.unwrap());
        let (kept, _) = engine.open_mls_state(&rooms).await.expect("the old key");
        let group = kept.get("mls", b"group").await.unwrap();
        assert_eq!(group.as_deref(), Some(&b"epoch"[..]), "{how}");
        engine.open_mls_state(&other).await.expect("the new key");
    }
}
