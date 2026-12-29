//! The keys a device makes for itself, after they were lost with other records (CIRISPersist#1389, `design/ceg-store/STEP2.md`):
//! a node that cannot seal does not serve, so it makes new ones, says so first of all, and writes nothing over the old.
#![cfg(feature = "ceg-under-test")]

use ciris_persist::federation::BlobStorage as _;
use ciris_persist::store::ceg::{for_tests, CegBackend, Errs, Signal};
use std::path::Path;

const MASTER: &str = "the content master";
const KEM: &str = "the content KEM identity";
/// Where the first record of each is.
const FIRST: &[u8] = &[0];

struct Keys {
    master: [u8; 32],
    public: String,
}

/// Both, made if they are not there; the pair opens.
async fn keys(ceg: &CegBackend) -> Keys {
    let master = ceg.load_or_init_content_master().await.expect("a master");
    let pair = ceg
        .load_or_init_content_kem_identity()
        .await
        .expect("a pair");
    ceg.load_content_kem_private_halves()
        .await
        .expect("the master opens it");
    Keys {
        master,
        public: pair.x25519_pubkey_b64,
    }
}

async fn open(folder: &Path) -> CegBackend {
    CegBackend::open(folder).await.expect("it opens")
}

fn heard(ceg: &CegBackend) -> Vec<Signal> {
    let mut signals = ceg.signals();
    std::iter::from_fn(|| signals.try_recv().ok()).collect()
}

/// The keys that the news says were made anew, and whether the old one is there.
fn new_keys(ceg: &CegBackend) -> Vec<(&'static str, bool)> {
    let news = ceg.news();
    assert!(!news.is_well());
    let new = news.new_keys.iter();
    new.map(|k| {
        assert!(!k.because.is_empty() && k.made.timestamp() > 1_600_000_000);
        (k.what, k.old_is_there)
    })
    .collect()
}

/// A store with both keys whose records of these spaces are then lost: the keys, and what the records said.
async fn lost(folder: &Path, spaces: &[&str]) -> (Keys, Vec<Vec<u8>>) {
    let ceg = open(folder).await;
    let before = keys(&ceg).await;
    assert!(ceg.news().is_well());
    let mut old = vec![];
    for space in spaces {
        let t = ceg.for_tests();
        old.push(t.fact(space, FIRST).await.unwrap().expect("its record"));
        t.delete_fact(space, FIRST).await.unwrap();
    }
    drop(ceg);
    for_tests::say_facts_were_lost(folder).unwrap();
    (before, old)
}

#[tokio::test]
async fn new_keys_are_named_first_and_nothing_is_written_over_the_old() {
    let folder = tempfile::tempdir().unwrap();
    let spaces = ["CONTENT_MASTER", "CONTENT_KEM"];
    let (before, old) = lost(folder.path(), &spaces).await;
    let ceg = open(folder.path()).await;
    // another answer that holds back comes before: the new key has its own message all the same
    use ciris_persist::federation::FederationDirectory as _;
    assert!(ceg.lookup_public_key("nobody").await.unwrap().is_none());
    let after = keys(&ceg).await;
    assert!(after.public != before.public);
    let hold_back = Signal::Answered {
        read: "lookup_public_key",
        errs: Errs::HoldsBack,
    };
    let at_open = Signal::AtOpen { records_lost: true };
    let (master, pair) = (
        Signal::NewKey { what: MASTER },
        Signal::NewKey { what: KEM },
    );
    assert_eq!(heard(&ceg), [at_open, hold_back, master, pair]);
    assert_eq!(new_keys(&ceg), [(MASTER, false), (KEM, false)]);
    for read in [MASTER, KEM] {
        assert_eq!(ceg.for_tests().may_have_lacked(read), 1, "{read}");
    }
    let again = keys(&ceg).await;
    assert_eq!(
        (again.master, &again.public),
        (after.master, &after.public),
        "once"
    );
    drop(ceg);

    // a later open says it again, first, and makes none
    let ceg = open(folder.path()).await;
    assert_eq!(heard(&ceg), [at_open, master, pair]);
    let again = keys(&ceg).await;
    assert_eq!((again.master, &again.public), (after.master, &after.public));
    assert_eq!(heard(&ceg).len(), 3);
    // somebody restores the old ones: they lie beside the new
    for (space, value) in spaces.iter().zip(&old) {
        let t = ceg.for_tests();
        assert_eq!(t.fact(space, FIRST).await.unwrap(), None);
        t.put_fact(space, FIRST, value).await.unwrap();
    }
    drop(ceg);
    let ceg = open(folder.path()).await;
    assert_eq!(new_keys(&ceg), [(MASTER, true), (KEM, true)]);
    let again = keys(&ceg).await;
    assert_eq!((again.master, &again.public), (after.master, &after.public));
}

/// The pair is there and no key opens it any more: a new one is made with the new master.
#[tokio::test]
async fn a_new_master_makes_a_new_pair() {
    let folder = tempfile::tempdir().unwrap();
    let (before, _) = lost(folder.path(), &["CONTENT_MASTER"]).await;
    let ceg = open(folder.path()).await;
    let after = keys(&ceg).await;
    if after.master == before.master {
        // the hardware's: it opens what is there, and the pair stays
        assert_eq!(after.public, before.public);
        return;
    }
    assert_ne!(after.public, before.public);
    assert_eq!(new_keys(&ceg), [(MASTER, false), (KEM, true)]);
}

/// What is there is used, though other facts were lost; and a lost pair alone leaves the master.
#[tokio::test]
async fn what_is_there_is_not_made_anew() {
    let folder = tempfile::tempdir().unwrap();
    let (before, _) = lost(folder.path(), &[]).await;
    let ceg = open(folder.path()).await;
    let after = keys(&ceg).await;
    assert_eq!(
        (after.master, &after.public),
        (before.master, &before.public)
    );
    assert_eq!(new_keys(&ceg), []);
    drop(ceg);

    let folder = tempfile::tempdir().unwrap();
    let (before, _) = lost(folder.path(), &["CONTENT_KEM"]).await;
    let ceg = open(folder.path()).await;
    let after = keys(&ceg).await;
    assert_eq!(after.master, before.master);
    assert_ne!(after.public, before.public);
    assert_eq!(new_keys(&ceg), [(KEM, false)]);
}

/// Two losses, and the clock goes back between them. The key that was made last counts, also when the one before it is restored:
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
    let folder = tempfile::tempdir().unwrap();
    lost(folder.path(), &["CONTENT_MASTER"]).await;
    let ceg = open(folder.path()).await;
    let second = ceg.load_or_init_content_master().await.unwrap();
    // the node takes something in
    import_baked_genesis(&ceg).await.expect("statements");
    let t = ceg.for_tests();
    let at = t.fact_keys("CONTENT_MASTER").await.unwrap().remove(0);
    let value = t.fact("CONTENT_MASTER", &at).await.unwrap().unwrap();
    t.delete_fact("CONTENT_MASTER", &at).await.unwrap();
    install(std::sync::Arc::new(Early));
    let third = ceg.load_or_init_content_master().await.unwrap();
    uninstall();
    if third == second {
        return; // the hardware's
    }
    t.put_fact("CONTENT_MASTER", &at, &value).await.unwrap();
    assert_eq!(t.fact_keys("CONTENT_MASTER").await.unwrap().len(), 2);
    assert!(ceg.load_or_init_content_master().await.unwrap() == third);
    drop(ceg);
    let ceg = open(folder.path()).await;
    assert!(ceg.load_or_init_content_master().await.unwrap() == third);
}

/// The kept state of rooms (`Engine::open_mls_state`) is a file of its own and not in this store. With a new master its open is
/// refused and never says "there is no such room"; and the file is not touched.
#[cfg(feature = "encrypted-kv")]
#[tokio::test]
async fn the_state_of_rooms_is_refused_and_not_empty() {
    use ciris_persist::encrypted_kv::EncryptedKVStore as _;
    use ciris_persist::{signing::LocalSigner, BackendDispatch, Engine};
    let open = |address: String| async move {
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x62; 32]);
        let signer = LocalSigner::from_parts(key, "ceg-lost-keys".into(), None, None);
        Engine::with_signer(std::sync::Arc::new(signer), &address)
            .await
            .expect("an engine")
    };
    let folder = tempfile::tempdir().unwrap();
    let store = folder.path().join("store");
    let (address, rooms) = (
        format!("ceg://{}", store.display()),
        folder.path().join("rooms.db"),
    );
    let engine = open(address.clone()).await;
    let (kept, _) = engine.open_mls_state(&rooms).await.expect("made");
    kept.put("mls", b"group", b"epoch").await.unwrap();
    drop(kept);
    let BackendDispatch::Ceg(ceg) = engine.backend() else {
        panic!("not the CEG store")
    };
    let before = ceg.load_or_init_content_master().await.unwrap();
    let t = ceg.for_tests();
    let old = t.fact("CONTENT_MASTER", FIRST).await.unwrap().unwrap();
    t.delete_fact("CONTENT_MASTER", FIRST).await.unwrap();
    drop(engine);
    for_tests::say_facts_were_lost(&store).unwrap();
    let engine = open(address).await;
    let BackendDispatch::Ceg(ceg) = engine.backend() else {
        panic!("not the CEG store")
    };
    let whole = std::fs::read(&rooms).expect("the file");
    let opened = engine.open_mls_state(&rooms).await;
    if ceg.load_or_init_content_master().await.unwrap() == before {
        assert!(opened.is_ok(), "the hardware's key is the same again");
        return;
    }
    use ciris_persist::encrypted_kv::KVError::{
        ContentMasterMadeAnew, HardwareCustodyUnavailable, WrongPassphrase,
    };
    let why = opened.err().expect("refused");
    // the second of what is below says that no hardware is there to try the key of a v49 store, which misleads
    let ContentMasterMadeAnew { source, made, .. } = &why else {
        panic!("it says why: {why}")
    };
    assert!(
        matches!(**source, WrongPassphrase | HardwareCustodyUnavailable(_)),
        "{why}"
    );
    assert!(std::error::Error::source(&why).is_some());
    assert!(
        std::fs::read(&rooms).expect("the file") == whole,
        "nothing is written"
    );
    let new = engine.store_news().unwrap().new_keys;
    assert_eq!((new.len(), new[0].what), (1, MASTER), "the news says why");
    assert_eq!(new[0].made, *made);
    // with the old master in use again it is all there
    let t = ceg.for_tests();
    for key in t.fact_keys("CONTENT_MASTER").await.unwrap() {
        t.delete_fact("CONTENT_MASTER", &key).await.unwrap();
    }
    t.put_fact("CONTENT_MASTER", FIRST, &old).await.unwrap();
    let (kept, _) = engine.open_mls_state(&rooms).await.expect("the old key");
    let group = kept.get("mls", b"group").await.unwrap();
    assert_eq!(group.as_deref(), Some(&b"epoch"[..]));
}
