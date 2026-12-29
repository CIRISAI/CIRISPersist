//! What the start of a node makes of its genesis when records were lost (CIRISPersist#1389, `design/ceg-store/step2/KEYS.md`,
//! section 11). The start asks one question, `import_baked_genesis`: is the bundle that is built in to be put here?
#![cfg(all(feature = "ceg-under-test", feature = "test-anchor"))]

use ciris_persist::federation::edition2::fixture_genesis::{bundle_v2, mock_attestation_root_der};
use ciris_persist::federation::edition2::genesis::{
    add_test_attestation_root, genesis_in_force, import_baked_genesis, put_genesis_bundle, Anchor,
    BakedImport,
};
use ciris_persist::federation::edition2::receipts::statement_id_of;
use ciris_persist::federation::FederationDirectory as _;
use ciris_persist::store::ceg::{for_tests, CegBackend};
use std::path::Path;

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

/// Open the folder again after its facts were lost, and let the reads go on, as the owner decided.
async fn open_with_lost_facts(folder: &Path) -> CegBackend {
    for_tests::say_facts_were_lost(folder).expect("said");
    let ceg = CegBackend::open(folder).await.expect("open");
    assert!(!ceg.for_tests().absence_is_sure());
    for read in [
        "fold_held",
        "fold_state",
        "lookup_public_key",
        "purge_tombstoned",
    ] {
        ceg.for_tests().let_go_on(read);
    }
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

/// **This holds what is, and it is a danger.** A node with another root than the one that is built in, and the voices of its
/// genesis are damaged. The facts are whole, so the state "records lost" is not told. The start finds no genesis and puts the
/// one that is built in; and when a peer brings the right one again, both are in force.
#[tokio::test]
async fn the_start_puts_a_second_genesis_where_the_first_is_damaged() {
    let (offer, other) = another();
    let folder = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    put_genesis_bundle(&ceg, &offer, Some(&other))
        .await
        .expect("placed");
    let mine = in_force(&ceg).await;
    let start = import_baked_genesis(&ceg).await.expect("asked");
    assert!(
        matches!(start, BakedImport::ForeignRoot(_)),
        "whole, it is left alone: {start:?}"
    );
    for voice in ceg.edition2_objects(BUNDLE).await.unwrap() {
        let id = statement_id_of(&voice).unwrap();
        ceg.for_tests().damage_statement(&id).await.unwrap();
    }
    drop(ceg);
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    assert!(ceg.for_tests().absence_is_sure());
    assert!(in_force(&ceg).await.is_empty());
    let start = import_baked_genesis(&ceg).await.expect("asked");
    assert_eq!(start, BakedImport::Imported(vec![BUILT_IN.into()]));
    assert_eq!(in_force(&ceg).await, [&BUILT_IN[..8]]);
    put_genesis_bundle(&ceg, &offer, Some(&other))
        .await
        .expect("it comes again");
    let both = in_force(&ceg).await;
    assert!(both.len() == 2 && both.contains(&mine[0]), "{both:?}");
}
