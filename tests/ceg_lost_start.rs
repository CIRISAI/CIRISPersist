//! What the start of a node makes of its genesis when records were lost (CIRISPersist#1389, `design/ceg-store/step2/KEYS.md`,
//! section 11). The start asks one question, `import_baked_genesis`: is the bundle that is built in to be put here?
#![cfg(all(feature = "ceg-under-test", feature = "test-anchor"))]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::federation::edition2::fixture_genesis::{bundle_v2, mock_attestation_root_der};
use ciris_persist::federation::edition2::genesis::{
    add_test_attestation_root, genesis_in_force, import_baked_genesis, put_genesis_bundle, Anchor,
    BakedImport,
};
use ciris_persist::federation::edition2::receipts::statement_id_of;
use ciris_persist::federation::FederationDirectory as _;
use ciris_persist::signing::LocalSigner;
use ciris_persist::store::ceg::{for_tests, CegBackend};
use ciris_persist::{BackendDispatch, Engine};
use ed25519_dalek::SigningKey;
use std::path::Path;
use std::sync::Arc;

const BUNDLE: &str = "ceg-genesis-bundle/2";
const BUILT_IN: &str = "cb9ada31fbce34103a8b01acecc67bbb8cb0e96c1210bb83e40c5f34d8e6deb5";

fn package(name: &str) -> Vec<u8> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR"));
    let folder = folder.join("tests/vectors/genesis/humanity-accord-v1/package");
    std::fs::read(folder.join(name)).expect(name)
}

fn anchor() -> Anchor {
    Anchor::ObjectId(hex::decode(BUILT_IN).unwrap().try_into().unwrap())
}

/// The first `n` voices of the bundle that is built in, with the rows it names.
fn built_in(n: usize) -> Vec<Vec<u8>> {
    let rows = [
        "holder-record-0",
        "holder-record-1",
        "holder-record-2",
        "seat-record-0",
        "seat-binding-0",
    ];
    let rows = rows.iter().map(|f| package(&format!("{f}.cose")));
    rows.chain((0..n).map(|n| package(&format!("voice-{n}.cose"))))
        .collect()
}

/// A whole first bundle of another root, the test's own, and its anchor.
fn another() -> (Vec<Vec<u8>>, Anchor) {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    add_test_attestation_root(mock_attestation_root_der());
    let c = bundle_v2();
    let rows = c.rows_in_put_order().into_iter();
    let rows = rows.map(|r| r.statement.clone());
    (
        rows.chain(c.voices.iter().cloned()).collect(),
        Anchor::ObjectId(c.object_id),
    )
}

/// The bundles in force, by the beginning of their ids.
async fn in_force(ceg: &CegBackend) -> Vec<String> {
    let g = genesis_in_force(ceg).await.expect("read");
    g.valid
        .iter()
        .map(|p| hex::encode(&p.object_id[..4]))
        .collect()
}

/// Open the folder again after its facts were lost.
async fn open_with_lost_facts(folder: &Path) -> CegBackend {
    for_tests::say_facts_were_lost(folder).expect("said");
    let ceg = CegBackend::open(folder).await.expect("open");
    assert!(!ceg.for_tests().absence_is_sure());
    ceg
}

/// The genesis is statements and no fact. Whatever facts were lost, it is read from them, and the start puts no second one.
#[tokio::test]
async fn a_whole_genesis_is_found_though_facts_were_lost() {
    let folder = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    let first = import_baked_genesis(&ceg)
        .await
        .expect("a fresh store takes it");
    assert_eq!(first, BakedImport::Imported(vec![BUILT_IN.into()]));
    drop(ceg);
    let ceg = open_with_lost_facts(folder.path()).await;
    let again = import_baked_genesis(&ceg).await.expect("asked");
    assert_eq!(again, BakedImport::AlreadyHeld);
    assert_eq!(in_force(&ceg).await, [&BUILT_IN[..8]]);
}

/// A first bundle short of its count has a fact, its fold record. Without the record it is still not in force, for the count is
/// asked again of its voices.
#[tokio::test]
async fn a_short_genesis_whose_hold_was_lost_is_not_in_force() {
    let _alone = SERIAL.lock().await;
    let (offer, other) = another();
    for (offer, id) in [
        (built_in(2), anchor()),
        (offer[..offer.len() - 1].to_vec(), other),
    ] {
        let folder = tempfile::tempdir().unwrap();
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        let said = put_genesis_bundle(&ceg, &offer, Some(&id))
            .await
            .expect("kept");
        assert!(said.placed.is_empty() && in_force(&ceg).await.is_empty());
        let Anchor::ObjectId(id) = id else {
            panic!("an id")
        };
        assert!(ceg.for_tests().fact("FOLD", &id).await.unwrap().is_some());
        ceg.for_tests().delete_fact("FOLD", &id).await.unwrap();
        drop(ceg);
        let ceg = open_with_lost_facts(folder.path()).await;
        assert_eq!(ceg.edition2_objects(BUNDLE).await.unwrap().len(), 2);
        assert!(
            in_force(&ceg).await.is_empty(),
            "two of three voices root nothing"
        );
        import_baked_genesis(&ceg)
            .await
            .expect("the start puts the one that is built in");
        assert_eq!(in_force(&ceg).await, [&BUILT_IN[..8]]);
    }
}

/// The whole start of an engine, as a host does it. The mode in which another root can be placed is off meanwhile, for in it
/// the start puts nothing at all.
async fn start(folder: &Path) -> Engine {
    std::env::remove_var("CIRIS_TESTING_MODE");
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[0x64; 32], "ceg-lost-start").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x64; 32]),
        "ceg-lost-start".into(),
        Some(Arc::new(mldsa)),
        Some("ceg-lost-start".into()),
    ));
    let address = format!("ceg://{}", folder.display());
    Engine::with_signer(signer, &address)
        .await
        .expect("it opens, whatever is lost")
}

fn ceg_of(engine: &Engine) -> &CegBackend {
    let BackendDispatch::Ceg(ceg) = engine.backend() else {
        panic!("not the CEG store");
    };
    ceg
}

/// Damage every voice of every bundle. With `nameless` the index is gone too, so nothing says what the damaged ones were.
async fn damage_the_genesis(folder: &Path, nameless: bool) {
    let ceg = CegBackend::open(folder).await.unwrap();
    let voices = ceg.edition2_objects(BUNDLE).await.unwrap();
    assert!(!voices.is_empty());
    for voice in voices {
        let id = statement_id_of(&voice).unwrap();
        ceg.for_tests().damage_statement(&id).await.unwrap();
    }
    drop(ceg);
    if nameless {
        std::fs::remove_file(folder.join("index")).unwrap();
    }
}

/// What a host is told: the damaged bundles, by the beginning of their ids, and whether there is damage without a name.
fn told(engine: &Engine) -> Option<(Vec<String>, bool)> {
    let news = engine.store_news().expect("this backend has news");
    let mut signals = engine.store_signals().expect("and signals");
    let signals: Vec<_> = std::iter::from_fn(|| signals.try_recv().ok()).collect();
    assert_eq!(
        signals.contains(&ciris_persist::store::ceg::Signal::OpenedWithoutRoot),
        news.opened_without_root.is_some(),
        "a host that listens is told: {signals:?}"
    );
    let left = news.opened_without_root?;
    let named = left.damaged_bundles.iter().map(|b| hex::encode(&b[..4]));
    Some((named.collect(), left.damaged_without_name))
}

/// The tests of a start set the process to the mode of a test and back.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// **A node with another root, and its genesis is damaged. The start puts nothing over it**, says so, and goes on. When a
/// peer brings the right one again, that one alone is in force. Without the rule the built-in one was put, and then both were.
#[tokio::test]
async fn the_start_puts_no_genesis_over_a_damaged_one() {
    let _alone = SERIAL.lock().await;
    for nameless in [false, true] {
        let (offer, other) = another();
        let folder = tempfile::tempdir().unwrap();
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        put_genesis_bundle(&ceg, &offer, Some(&other))
            .await
            .expect("placed");
        let mine = in_force(&ceg).await;
        drop(ceg);
        let engine = start(folder.path()).await;
        assert_eq!(
            (in_force(ceg_of(&engine)).await, told(&engine)),
            (mine.clone(), None),
            "whole"
        );
        // as on every node that ran: something comes after the genesis. The very last commit is another thing: with the index
        // gone, damage in it looks like a write that a power cut stopped, and is cut off without a word
        let key = engine
            .register_self_federation_key("node", None, None)
            .await;
        key.expect("a key");
        drop(engine);
        damage_the_genesis(folder.path(), nameless).await;
        for again in 0..2 {
            let engine = start(folder.path()).await;
            if nameless && again == 1 {
                // KNOWN: only the open that reads that part of the log tells of damage without a name. The next one knows
                // nothing of it, until the store writes it down
                assert_eq!(told(&engine), None);
                assert_eq!(in_force(ceg_of(&engine)).await, [&BUILT_IN[..8]]);
                continue;
            }
            assert!(
                in_force(ceg_of(&engine)).await.is_empty(),
                "nothing was put"
            );
            let named = if nameless { vec![] } else { mine.clone() };
            assert_eq!(told(&engine), Some((named, nameless)));
            // it goes on: a statement is taken
            let key = engine
                .register_self_federation_key("node", None, None)
                .await;
            key.expect("the node goes on");
        }
        if !nameless {
            let (offer, other) = another();
            let ceg = CegBackend::open(folder.path()).await.unwrap();
            put_genesis_bundle(&ceg, &offer, Some(&other))
                .await
                .expect("it comes again");
            assert_eq!(in_force(&ceg).await, mine);
            drop(ceg);
            let engine = start(folder.path()).await;
            assert_eq!(
                (in_force(ceg_of(&engine)).await, told(&engine)),
                (mine, None)
            );
        }
    }
}

/// The other side: a node on the built-in root gets its damaged genesis again, where the index still names the damaged voices,
/// or where they have no name and the node's own acceptance names the bundle.
#[tokio::test]
async fn the_start_mends_the_genesis_that_is_built_in() {
    let _alone = SERIAL.lock().await;
    for (nameless, accepted) in [(false, false), (true, true), (true, false)] {
        let folder = tempfile::tempdir().unwrap();
        let engine = start(folder.path()).await;
        assert_eq!(in_force(ceg_of(&engine)).await, [&BUILT_IN[..8]]);
        engine
            .register_self_federation_key("node", None, None)
            .await
            .expect("a key");
        if accepted {
            engine
                .accept_root("humanity-accord")
                .await
                .expect("accepted");
        }
        drop(engine);
        damage_the_genesis(folder.path(), nameless).await;
        let engine = start(folder.path()).await;
        if nameless && !accepted {
            assert!(
                in_force(ceg_of(&engine)).await.is_empty(),
                "nobody knows which it was"
            );
            assert_eq!(told(&engine), Some((vec![], true)));
            // and the way back that the news names
            import_baked_genesis(ceg_of(&engine))
                .await
                .expect("put by the host");
        } else {
            assert_eq!(told(&engine), None);
        }
        assert_eq!(in_force(ceg_of(&engine)).await, [&BUILT_IN[..8]]);
    }
}

/// Damage elsewhere, without a name, and the genesis of another root can be read: nobody is told that there is no root.
#[tokio::test]
async fn damage_beside_a_genesis_that_can_be_read() {
    let _alone = SERIAL.lock().await;
    let (offer, other) = another();
    let folder = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    put_genesis_bundle(&ceg, &offer, Some(&other))
        .await
        .expect("placed");
    let mine = in_force(&ceg).await;
    drop(ceg);
    let engine = start(folder.path()).await;
    let key = engine
        .register_self_federation_key("node", None, None)
        .await
        .expect("a key");
    let records = engine
        .federation_directory()
        .edition2_statements_about("key:record", &key)
        .await
        .unwrap();
    let id = statement_id_of(&records[0]).unwrap();
    engine
        .accept_root("humanity-accord")
        .await
        .expect("something comes after it");
    ceg_of(&engine)
        .for_tests()
        .damage_statement(&id)
        .await
        .unwrap();
    drop(engine);
    std::fs::remove_file(folder.path().join("index")).unwrap();
    let engine = start(folder.path()).await;
    assert!(!engine.store_news().unwrap().damage_at_open.is_empty());
    assert_eq!(
        (in_force(ceg_of(&engine)).await, told(&engine)),
        (mine, None)
    );
}
