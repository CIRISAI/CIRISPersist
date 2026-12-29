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
use ciris_persist::store::ceg::{for_tests, on_sim, CegBackend};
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
    start_as(folder, 0x64).await
}

async fn start_as(folder: &Path, seed: u8) -> Engine {
    start_at(&format!("ceg://{}", folder.display()), seed).await
}

async fn start_at(address: &str, seed: u8) -> Engine {
    std::env::remove_var("CIRIS_TESTING_MODE");
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "ceg-lost-start").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        "ceg-lost-start".into(),
        Some(Arc::new(mldsa)),
        Some("ceg-lost-start".into()),
    ));
    Engine::with_signer(signer, address)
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
    assert!(!left.log_lost, "nothing here loses a whole log");
    Some((named.collect(), left.damaged_without_name))
}

/// What the start has written down of a lost root.
async fn noted(engine: &Engine) -> bool {
    let note = ceg_of(engine)
        .for_tests()
        .fact("DEVICE", b"root lost")
        .await;
    note.expect("read").is_some()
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
            // only one open reads that part of the log and finds damage without a name. The start has written it down
            let news = engine.store_news().unwrap();
            let since = news.opened_without_root.expect("told").since;
            assert_eq!(since.is_some(), again > 0);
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
        {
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

/// **The whole log of statements is lost**, its files gone or nothing in them readable, on a node of another root and on one of the root that is
/// built in. Nothing is left that says which it was, so nothing is put: at no start, also after the host had the files removed. A root in
/// force ends it, and then the start puts nothing and tells nothing.
#[tokio::test]
async fn the_whole_log_of_statements_is_lost() {
    use ciris_persist::store::ceg::Which;
    let _alone = SERIAL.lock().await;
    for (gone, built_in_one) in [(true, true), (true, false), (false, true), (false, false)] {
        let case = format!("gone {gone}, the built-in one {built_in_one}");
        let (offer, other) = another();
        let folder = tempfile::tempdir().unwrap();
        if !built_in_one {
            let ceg = CegBackend::open(folder.path()).await.unwrap();
            put_genesis_bundle(&ceg, &offer, Some(&other))
                .await
                .expect("placed");
        }
        let engine = start(folder.path()).await;
        let mine = in_force(ceg_of(&engine)).await;
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[0] == BUILT_IN[..8], built_in_one);
        assert!(!noted(&engine).await);
        drop(engine);
        for file in std::fs::read_dir(folder.path()).unwrap() {
            let file = file.unwrap();
            if file.file_name().to_string_lossy().starts_with("log-") {
                if gone {
                    std::fs::remove_file(file.path()).unwrap();
                } else {
                    let len = file.metadata().unwrap().len() as usize;
                    std::fs::write(file.path(), vec![7; len]).unwrap();
                }
            }
        }
        let mut first = None;
        for again in 0..4 {
            let engine = start(folder.path()).await;
            assert!(
                in_force(ceg_of(&engine)).await.is_empty(),
                "{case}, {again}"
            );
            let news = engine.store_news().unwrap();
            let left = news.opened_without_root.clone().expect("told");
            // the last start is without what the first one wrote down, and without the files
            assert_eq!(left.log_lost, again < 3, "{case}, {again}");
            assert!(left.damaged_without_name && news.statements_lost, "{case}");
            assert!(left.damaged_bundles.is_empty());
            assert!(noted(&engine).await && !news.is_well());
            // it is known since the first start
            match again {
                0 | 3 => assert_eq!(left.since, None),
                1 => first = left.since,
                _ => assert!(first.is_some() && left.since == first),
            }
            if again == 2 {
                let tests = ceg_of(&engine).for_tests();
                tests.delete_fact("DEVICE", b"root lost").await.unwrap();
            }
            // it goes on
            let key = engine.register_self_federation_key("node", None, None);
            key.await.expect("the node goes on");
            if again == 1 {
                let removed = engine.remove_files_set_aside(Which::Statements).await;
                assert!(removed.unwrap(), "{case}: also where no file was left");
            }
        }
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        if built_in_one {
            import_baked_genesis(&ceg).await.expect("put by the host");
        } else {
            std::env::set_var("CIRIS_TESTING_MODE", "true");
            put_genesis_bundle(&ceg, &offer, Some(&other))
                .await
                .expect("it comes again");
        }
        drop(ceg);
        for _ in 0..2 {
            let engine = start(folder.path()).await;
            assert_eq!(in_force(ceg_of(&engine)).await, mine, "{case}");
            assert!(engine.store_news().unwrap().opened_without_root.is_none());
            assert!(!noted(&engine).await, "a root in force ends it");
        }
    }
}

/// The other constructor, `with_signer_pre_genesis`: it puts no genesis, whatever is held, and tells of a lost root as the others do. On a
/// new store there is nothing to tell.
#[tokio::test]
async fn a_start_that_never_puts_a_genesis_tells_of_a_lost_one() {
    let _alone = SERIAL.lock().await;
    let pre_genesis = |folder: std::path::PathBuf| async move {
        let key = SigningKey::from_bytes(&[0x64; 32]);
        let signer = LocalSigner::from_parts(key, "ceg-lost-start".into(), None, None);
        let address = format!("ceg://{}", folder.display());
        let engine = Engine::with_signer_pre_genesis(Arc::new(signer), &address).await;
        engine.expect("it opens")
    };
    let new = tempfile::tempdir().unwrap();
    for _ in 0..2 {
        let engine = pre_genesis(new.path().to_owned()).await;
        assert_eq!(told(&engine), None);
        assert!(!noted(&engine).await && in_force(ceg_of(&engine)).await.is_empty());
    }
    for nameless in [false, true] {
        let folder = tempfile::tempdir().unwrap();
        let engine = start(folder.path()).await;
        let key = engine.register_self_federation_key("node", None, None);
        key.await.expect("something comes after it");
        drop(engine);
        let engine = pre_genesis(folder.path().to_owned()).await;
        assert_eq!(told(&engine), None, "whole");
        drop(engine);
        damage_the_genesis(folder.path(), nameless).await;
        let named = if nameless {
            vec![]
        } else {
            vec![BUILT_IN[..8].to_owned()]
        };
        for _ in 0..2 {
            let engine = pre_genesis(folder.path().to_owned()).await;
            assert_eq!(told(&engine), Some((named.clone(), nameless)));
            assert!(in_force(ceg_of(&engine)).await.is_empty());
        }
        // another constructor puts it where the index named it
        let engine = start(folder.path()).await;
        assert_eq!(in_force(ceg_of(&engine)).await.is_empty(), nameless);
        assert_eq!(told(&engine).is_some(), nameless);
    }
}

/// The disk gives an error for what an earlier start wrote down, and it passes. On that start nothing is put and the host is told. Nothing is
/// written because of it.
#[tokio::test]
async fn an_error_of_the_disk_is_no_lost_root() {
    let _alone = SERIAL.lock().await;
    let folder = tempfile::tempdir().unwrap();
    // the switch works for a fact that is there: a note that says nothing, of a node whose root is held
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    let note =
        br#"{"since":"2026-01-01T00:00:00Z","bundles":[],"without_name":false,"log_lost":false}"#;
    let tests = ceg.for_tests();
    tests.put_fact("DEVICE", b"root lost", note).await.unwrap();
    drop(ceg);
    for_tests::disk_gives_an_error(folder.path(), "DEVICE", true);
    let engine = start(folder.path()).await;
    assert!(in_force(ceg_of(&engine)).await.is_empty());
    assert_eq!(told(&engine), Some((vec![], true)));
    drop(engine);
    for_tests::disk_gives_an_error(folder.path(), "DEVICE", false);
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    let now = ceg.for_tests().fact("DEVICE", b"root lost").await.unwrap();
    assert_eq!(
        now.as_deref(),
        Some(&note[..]),
        "nothing is written because of it"
    );
}

/// The look for a lost root fails on a new node, for one start. Nothing is put and the host is told, but that is not written down: the next
/// start puts the genesis as on any new node.
#[tokio::test]
async fn a_look_that_fails_once_is_no_lost_root() {
    let _alone = SERIAL.lock().await;
    let folder = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    ceg.for_tests().fails("unreadable_bundles");
    let engine = start(folder.path()).await;
    assert!(in_force(ceg_of(&engine)).await.is_empty());
    assert_eq!(told(&engine), Some((vec![], true)));
    assert!(!noted(&engine).await);
    drop((engine, ceg));
    let engine = start(folder.path()).await;
    assert_eq!(in_force(ceg_of(&engine)).await, [&BUILT_IN[..8]]);
    assert_eq!(told(&engine), None);
}

/// What a start wrote down of a lost root is a fact, and it is lost too. The next start finds the damage itself, for it looks through the whole
/// log, and puts nothing. It does not know since when.
#[tokio::test]
async fn what_was_written_down_of_a_lost_root_is_lost_too() {
    let _alone = SERIAL.lock().await;
    let (offer, other) = another();
    let folder = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    put_genesis_bundle(&ceg, &offer, Some(&other))
        .await
        .expect("placed");
    drop(ceg);
    let engine = start(folder.path()).await;
    let key = engine.register_self_federation_key("node", None, None);
    key.await.expect("something comes after it");
    drop(engine);
    damage_the_genesis(folder.path(), true).await;
    let engine = start(folder.path()).await;
    assert_eq!(told(&engine), Some((vec![], true)));
    let tests = ceg_of(&engine).for_tests();
    tests.delete_fact("DEVICE", b"root lost").await.unwrap();
    drop(engine);
    for_tests::say_facts_were_lost(folder.path()).unwrap();
    let engine = start(folder.path()).await;
    assert!(in_force(ceg_of(&engine)).await.is_empty());
    assert_eq!(told(&engine), Some((vec![], true)));
    let news = engine.store_news().unwrap();
    assert!(news.opened_without_root.unwrap().since.is_none());
    let mut answers = news.answers.iter();
    let answer = answers.find(|a| a.read == "unreadable_bundles").unwrap();
    assert!(news.records_lost && answer.given > 0);
}

/// A node that never had a root, and one statement of it is damaged, which was no bundle. If the index still knows what it was, the start puts the
/// genesis as on any node. If nothing says what it was, it may have been a bundle: nothing is put, and the host is told.
#[tokio::test]
async fn damage_on_a_node_that_never_had_a_root() {
    let _alone = SERIAL.lock().await;
    for nameless in [false, true] {
        let folder = tempfile::tempdir().unwrap();
        let address = format!("ceg://{}", folder.path().display());
        let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[0x64; 32], "ceg-lost-start").unwrap();
        let signer = Arc::new(LocalSigner::from_parts(
            SigningKey::from_bytes(&[0x64; 32]),
            "ceg-lost-start".into(),
            Some(Arc::new(mldsa)),
            Some("ceg-lost-start".into()),
        ));
        let engine = Engine::with_signer_pre_genesis(signer, &address).await;
        let engine = engine.expect("it opens");
        let key = engine.register_self_federation_key("node", None, None);
        let key = key.await.expect("a key");
        let dir = engine.federation_directory();
        let records = dir.edition2_statements_about("key:record", &key).await;
        let id = statement_id_of(&records.unwrap()[0]).unwrap();
        let tests = ceg_of(&engine).for_tests();
        tests.damage_statement(&id).await.unwrap();
        drop((dir, engine));
        if nameless {
            std::fs::remove_file(folder.path().join("index")).unwrap();
        }
        for _ in 0..2 {
            let engine = start(folder.path()).await;
            assert_eq!(told(&engine), nameless.then(|| (vec![], true)));
            let put = in_force(ceg_of(&engine)).await;
            assert_eq!(put.is_empty(), nameless, "{put:?}");
        }
    }
}

/// Which acceptance says that the lost root was the built-in one: only one of this node or its owner, and only one of that very root. Here the node
/// had accepted another root; or it holds a stranger's acceptance of the built-in one. Nothing is put.
#[tokio::test]
async fn whose_acceptance_counts_and_of_which_root() {
    use ciris_persist::ask::produce::{accept_root_citing, BindingScope, Pen};
    use ciris_persist::federation::edition2::ingest::{put_statement, INGEST_TIER};
    use ciris_persist::federation::edition2::produce::signer_identity;
    let _alone = SERIAL.lock().await;
    for another_root in [true, false] {
        let folder = tempfile::tempdir().unwrap();
        if another_root {
            let (offer, other) = another();
            let ceg = CegBackend::open(folder.path()).await.unwrap();
            put_genesis_bundle(&ceg, &offer, Some(&other))
                .await
                .expect("placed");
        }
        let engine = start(folder.path()).await;
        assert_eq!(
            in_force(ceg_of(&engine)).await != [&BUILT_IN[..8]],
            another_root
        );
        let key = engine.register_self_federation_key("node", None, None);
        key.await.expect("a key");
        let dir = engine.federation_directory();
        if another_root {
            // `accept_root` names the root that this program was built with, so the row is made here
            let key = SigningKey::from_bytes(&[0x64; 32]);
            let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[0x64; 32], "ceg-lost-start");
            let mldsa = Arc::new(mldsa.unwrap());
            let signer = LocalSigner::from_parts(key, "x".into(), Some(mldsa), Some("x".into()));
            let (kid, iss) = signer_identity(&signer).await.expect("an identity");
            let pen = Pen { kid, iss };
            let bundle = bundle_v2().object_id;
            let scope = BindingScope::SelfScope;
            let at = chrono::Utc::now().timestamp_millis() as u64;
            let draft =
                accept_root_citing(&pen, "humanity-accord", Some(&bundle), &[], at, &scope, &[]);
            let row = engine.sign_draft(&draft.expect("a draft")).await;
            let row = row.expect("signed");
            let put = engine.put_edition2_statement(&row, None).await;
            put.expect("its own root");
        } else {
            let theirs = tempfile::tempdir().unwrap();
            let stranger = start_as(theirs.path(), 0x65).await;
            let key = stranger.register_self_federation_key("node", None, None);
            key.await.expect("a key");
            let accepted = stranger.accept_root("humanity-accord").await;
            accepted.expect("the built-in root");
            let all = stranger.federation_directory();
            let all = all.edition2_statements_since(None, 1000).await;
            for st in all.expect("the feed") {
                // a voice of the bundle is no row, and both nodes have it
                if ciris_persist::ask::rows::decode_statement(&st.bytes).is_err() {
                    continue;
                }
                let held = put_statement(dir.as_ref(), &st.bytes, None, INGEST_TIER).await;
                held.expect("held");
            }
        }
        drop((dir, engine));
        damage_the_genesis(folder.path(), true).await;
        let engine = start(folder.path()).await;
        assert!(in_force(ceg_of(&engine)).await.is_empty(), "{another_root}");
        assert_eq!(told(&engine), Some((vec![], true)));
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

/// **A node with lost records and a full disk starts, serves and says so**, by the whole start of an engine, each step of which may want to write.
/// The loss was found by an earlier open; or it is found now. What it cannot write is an error at that call, and when there is room again it
/// goes on after a new start. **Known: without its index it does not start**, for that has to be made anew and takes room.
#[tokio::test(flavor = "multi_thread")]
async fn lost_records_and_a_full_disk_stop_no_start() {
    use ceg_store::sim::SimFiles;
    for case in ["known", "found now", "found now, and no index"] {
        let files = SimFiles::new().deletes_are_safe();
        let name = format!("lost-and-full-{}", case.replace([',', ' '], "-"));
        let address = format!("ceg://{name}");
        on_sim::put_disk(&name, &files);
        let root = {
            let engine = start_at(&address, 0x64).await;
            let tests = ceg_of(&engine).for_tests();
            tests.put_fact("DEVICE", b"a", b"1").await.unwrap();
            tests.put_fact("DEVICE", b"b", b"2").await.unwrap();
            in_force(ceg_of(&engine)).await
        };
        assert!(!root.is_empty(), "the genesis that is built in");
        let mut disk = files.disk();
        if case == "known" {
            disk.0.insert("facts-lost".into(), Arc::new(vec![]));
        } else {
            let own = disk.0.keys().filter(|f| f.starts_with("own-")).max();
            let own = own.expect("a log of facts").clone();
            let mut bytes = (*disk.0[&own]).clone();
            // the key's record and all behind it
            let at = bytes.windows(2).rposition(|w| w == b"a1").unwrap_or(600);
            bytes[at..].iter_mut().for_each(|b| *b ^= 0x55);
            disk.0.insert(own, Arc::new(bytes));
        }
        if case.ends_with("no index") {
            disk.0.remove("index");
        }
        let files = SimFiles::from_disk(disk, false).deletes_are_safe();
        files.set_free(Some(0));
        on_sim::put_disk(&name, &files);
        if case.ends_with("no index") {
            // KNOWN, and not by the loss: a sound store without its index does not open either without room for a new one
            let said = CegBackend::open(&name).await.map(drop).unwrap_err();
            assert!(said.to_string().contains("the disk is full"), "{said}");
            files.set_free(None);
            let engine = start_at(&address, 0x64).await;
            assert!(!engine.store_news().unwrap().is_well(), "{case}");
            assert_eq!(in_force(ceg_of(&engine)).await, root, "{case}");
            on_sim::take_disk(&name);
            continue;
        }
        let engine = start_at(&address, 0x64).await;
        if case == "found now" {
            // with its index the open does not read there: the first who looks finds it
            let all = engine.everything_lost().await.unwrap().unwrap();
            assert!(!all.places.is_empty(), "{all:?}");
        }
        let news = engine.store_news().unwrap();
        assert!(!news.is_well(), "{case}: {news:?}");
        assert!(case != "known" || news.records_lost, "{case}: {news:?}");
        let mut signals = engine.store_signals().unwrap();
        assert!(signals.try_recv().is_ok(), "{case}: the host hears it");
        // it serves
        assert_eq!(in_force(ceg_of(&engine)).await, root, "{case}");
        let tests = ceg_of(&engine).for_tests();
        let refused = tests.put_fact("DEVICE", b"c", &[3; 1 << 16]).await;
        assert!(refused.is_err(), "{case}: there is no room");
        files.set_free(None);
        let without_a_new_start = tests.put_fact("DEVICE", b"d", b"4").await;
        // KNOWN until the store goes on after a full disk by itself (step 1): then this is taken
        assert!(without_a_new_start.is_err(), "{case}");
        drop(engine);
        let engine = start_at(&address, 0x64).await;
        if case != "found now" {
            assert!(!engine.store_news().unwrap().is_well(), "{case}");
        }
        let tests = ceg_of(&engine).for_tests();
        tests.put_fact("DEVICE", b"c", b"3").await.expect(case);
        on_sim::take_disk(&name);
    }
}

/// **A sync fails, and the store takes no writes any more until it is opened anew.** The host hears it, with the time and with what the store
/// said; the news and the list of all that is lost have it as long as it is so; reads go on. After a new start it is gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_store_that_takes_no_writes_says_so() {
    use ceg_store::sim::{Fault, SimFiles};
    use ciris_persist::store::ceg::Signal;
    let files = SimFiles::new().deletes_are_safe();
    on_sim::put_disk("no-writes", &files);
    let engine = start_at("ceg://no-writes", 0x64).await;
    let tests = ceg_of(&engine).for_tests();
    tests.put_fact("DEVICE", b"a", b"1").await.unwrap();
    let news = engine.store_news().unwrap();
    assert!(
        news.stopped_for_writes.is_none() && news.is_well(),
        "{news:?}"
    );
    let mut signals = engine.store_signals().unwrap();
    assert!(signals.try_recv().is_err());

    let before = chrono::Utc::now();
    // whichever operation of the next write is its sync
    for at in 0..8 {
        files.fail_at(files.operations() + at, Fault::Sync);
    }
    let failed = tests.put_fact("DEVICE", b"b", b"2").await.unwrap_err();
    files.heal();
    assert_eq!(signals.try_recv(), Ok(Signal::StoppedForWrites));
    let stopped = engine.store_news().unwrap().stopped_for_writes;
    let stopped = stopped.expect("told");
    assert!(before <= stopped.since && stopped.since <= chrono::Utc::now());
    let failed = failed.to_string();
    assert!(failed.contains(&stopped.why), "{failed}: {}", stopped.why);

    // another write says something else, and what is told stays
    let again = tests.put_fact("DEVICE", b"c", b"3").await.unwrap_err();
    assert!(
        again.to_string().contains("stopped by an earlier error"),
        "{again}"
    );
    let news = engine.store_news().unwrap();
    assert!(!news.is_well());
    assert_eq!(news.stopped_for_writes.as_ref(), Some(&stopped));
    let all = engine.everything_lost().await.unwrap().unwrap();
    assert_eq!(all.stopped_for_writes, Some(stopped));
    assert!(signals.try_recv().is_err(), "once");
    let a = tests.fact("DEVICE", b"a").await.unwrap();
    assert_eq!(a.as_deref(), Some(&b"1"[..]), "reads go on");
    drop(engine);

    let engine = start_at("ceg://no-writes", 0x64).await;
    assert!(engine.store_news().unwrap().stopped_for_writes.is_none());
    let tests = ceg_of(&engine).for_tests();
    tests
        .put_fact("DEVICE", b"c", b"3")
        .await
        .expect("a new start");
    on_sim::take_disk("no-writes");
}
