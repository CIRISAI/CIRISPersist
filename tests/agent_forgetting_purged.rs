//! As `agent_forgetting.rs`: the holders of the accord purge the row by which an agent forgot a record. In a file of its own,
//! for it moves the clock.
#![cfg(all(feature = "sqlite", feature = "cirisgraph", feature = "test-anchor"))]

#[path = "common/agent_places.rs"]
#[allow(unused_imports)]
mod agent_places;
#[path = "common/agent_scene.rs"]
#[allow(unused_imports)]
mod agent_scene;
#[path = "common/erase_scene.rs"]
#[allow(unused_imports)]
mod erase_scene;
#[path = "common/forgetting.rs"]
mod forgetting;
#[path = "common/scene_clock.rs"]
mod scene_clock;

use agent_places::*;
use agent_scene::{hold, id_of};
use ciris_persist::ask::produce::{
    further_voice, steward_purge_notice, Pen, PurgePlacement, StewardPurgeNotice,
};
use ciris_persist::ask::steward::row_record;
use ciris_persist::ask::takedown::origin;
use ciris_persist::federation::edition2::emit::Draft;
use ciris_persist::federation::edition2::fixture_genesis as ceremony;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::Engine;
use forgetting::*;

const HOUR_MS: i64 = 60 * 60 * 1000;

fn pen(holder: u8) -> Pen {
    Pen {
        kid: ceremony::kid_of(holder),
        iss: ceremony::identity_ref_of(holder),
    }
}

fn signed(holder: u8, d: &Draft) -> Vec<u8> {
    let key = ceremony::test_key(holder);
    d.assemble(key.sign(&d.sig_structure).expect("a holder signs"))
}

/// Two of three holders purge `row` on this node, and it is deleted when its time has come.
async fn purge(e: &Engine, row: &RowId) {
    // the ceremony is of a later day than the scene
    let at = ceremony::bundle_v2().asserted_at_ms + 4000;
    let ahead = i64::try_from(at - scene_clock::now_ms()).unwrap() + HOUR_MS;
    scene_clock::later(ahead);
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    let root = ceremony::mock_attestation_root_der();
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(root);
    ceremony::install_v2_engine(e).await.expect("a genesis");
    let dir = e.federation_directory();
    let root = ciris_persist::ask::root::in_force(dir.as_ref(), None, None).await;
    let root = root.expect("the genesis in force");
    let selection = [row_record(row)];
    let notice = StewardPurgeNotice {
        lineage: &root.family_key_id.expect("a name"),
        bundle: &root.bundle.expect("a bundle").0,
        selection: &selection,
        selection_counts: Some(&[("attestation", 1)]),
        content_holders: &[],
        jurisdiction: "US",
        good_faith_statement: "in good faith",
        claim_text: "a row",
        expires_at_ms: None,
        placement: PurgePlacement::Commons,
        asserted_at_ms: at,
    };
    let first = signed(
        1,
        &steward_purge_notice(&pen(1), &notice).expect("a notice"),
    );
    let second = signed(2, &further_voice(&first, &pen(2)).expect("a voice"));
    let notice = id_of(&first);
    hold(e, &[first, second]).await;
    let done = e
        .steward_purge_execute(&notice, &selection, origin::LOCAL)
        .await;
    let done = done.expect("it counts");
    scene_clock::later(73 * HOUR_MS);
    let done = e
        .purge_finalize(&done.notice_id)
        .await
        .expect("its time has come");
    assert_eq!(done.rows_dropped, 1);
    // back to the scene, whose keys have ended long before that day
    scene_clock::later(-(ahead + 73 * HOUR_MS));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_holders_purge_the_forgetting() {
    for (second, shows) in SHOWN {
        let t = Two::new(SQLITE).await;
        let row = forgotten(&t, second).await;
        purge(t.one(), &row).await;
        assert!(voices(t.one(), &row).await.is_empty());
        assert_eq!(sync_all(t.one()).await.not_ready, None);
        let heard = second == Second::Heard;
        assert_eq!(
            shown(&t, if heard { 0 } else { 2 }).await,
            shows,
            "{second:?}"
        );
        if heard {
            // the other place still has the row, and may offer it again: it is refused
            let (from, said) = (&t.w.n2.pen.iss, voices(t.two(), &row).await);
            assert_eq!(said.len(), 1);
            let put = t
                .one()
                .apply_replicated_statement_from(&said[0], &row.0, from);
            let no = put.await.expect_err("it was purged").to_string();
            assert!(no.contains("purge_tombstoned"), "{no}");
            assert!(voices(t.one(), &row).await.is_empty());
            assert_eq!(shown(&t, 0).await, shows);
        }
    }
}
