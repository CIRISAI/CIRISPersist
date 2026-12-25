//! v63.3.0 (CIRISServer#1052) — **the successor trust-root bundles held
//! short of their count.** A later bundle carrying one holder voice where two
//! are needed is kept, listed with the voice held and the count the door asks
//! for, and is not in force. The second holder's voice completes it: the list
//! is empty and the successor is in force.
//!
//! v63.4.0 -- **handed on as pending** (`ask::accord::accord_set`,
//! `AccordSet::pending`; CC 2.6.1.11 with 3.3.4): the voices kept for a short
//! successor, apart from the counted set and within the bounds the counted set
//! leaves. A second node offered them keeps the bundle short too where it has
//! the rows the bundle cites, and not otherwise. And the bounds on what a node
//! keeps short: four voices per signing key over one predecessor (a fifth
//! replaces that key's oldest; another key's are untouched), no voice of a key
//! the predecessor does not seat, and no lone voice of a holder the bundle
//! adds.
//!
//! On sqlite, and on postgres when `CIRIS_PERSIST_TEST_PG_URL` is set.
#![cfg(all(feature = "test-anchor", any(feature = "sqlite", feature = "postgres")))]

#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::accord::{accord_set, AccordSet};
use ciris_persist::federation::edition2::fixture_genesis::{
    bundle_v2, identity_ref_of, later_v2, TestCeremonyV2,
};
use ciris_persist::federation::edition2::genesis::{
    genesis_in_force, put_genesis_bundle, GenesisAdmission, HELD_VOICES_PER_KEY,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::receipts::statement_id_of;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

fn signer(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "held-successors").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("held-successors-{seed}"),
        Some(Arc::new(mldsa)),
        Some("held-successors".into()),
    ))
}

/// The named rows of `c` in put order, then its voices: a whole offer.
fn offer_of(c: &TestCeremonyV2) -> Vec<Vec<u8>> {
    let mut statements: Vec<Vec<u8>> = c
        .rows_in_put_order()
        .into_iter()
        .map(|r| r.statement.clone())
        .collect();
    statements.extend(c.voices.iter().cloned());
    statements
}

async fn offer(
    engine: &Engine,
    statements: &[Vec<u8>],
) -> Result<GenesisAdmission, ciris_persist::federation::Error> {
    put_genesis_bundle(engine.federation_directory().as_ref(), statements, None).await
}

async fn import(engine: &Engine, c: &TestCeremonyV2) {
    offer(engine, &offer_of(c))
        .await
        .expect("the door takes the bundle");
}

async fn node_on(seed: u8, dsn: &str) -> Engine {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
    Engine::with_signer_test_genesis(signer(seed), dsn)
        .await
        .expect("engine")
}

/// The whole accord set, unbounded.
async fn set_of(engine: &Engine) -> AccordSet {
    accord_set(
        engine.federation_directory().as_ref(),
        usize::MAX,
        usize::MAX,
    )
    .await
    .expect("the accord set")
}

/// The object id of the bundle in force.
async fn head_of(engine: &Engine) -> [u8; 32] {
    genesis_in_force(engine.federation_directory().as_ref())
        .await
        .expect("in force")
        .head
        .expect("a head")
        .object_id
}

async fn world(dsn: &str, dsn_peer: &str) {
    let node = node_on(0xD2, dsn).await;
    let peer = node_on(0xD3, dsn_peer).await;
    let v1 = bundle_v2();
    assert!(
        node.held_successors().await.expect("read").is_empty(),
        "nothing is held short at first"
    );

    let one = later_v2(v1, &[1, 2, 3], &[11, 12, 13], &[1]);
    import(&node, &one).await;
    let listed = node.held_successors().await.expect("read");
    assert_eq!(listed.len(), 1, "one successor is held short: {listed:?}");
    let h = &listed[0];
    assert_eq!(h.object, RowId(one.object_id));
    assert_eq!(h.prev, RowId(v1.object_id));
    assert_eq!(h.voices_held.len(), 1, "one voice held: {h:?}");
    assert_eq!(h.voices_needed, 2, "two of three are needed: {h:?}");
    assert!(!h.payload.is_empty());
    let dir = node.federation_directory();
    let head = genesis_in_force(dir.as_ref())
        .await
        .expect("in force")
        .head
        .expect("a head");
    assert_eq!(
        head.object_id, v1.object_id,
        "the first bundle is still the one in force"
    );
    // CC 2.6.1.11 with 3.3.4 (rc24 c31dc103): a node may serve a successor
    // held short of its count to anyone, as pending.
    {
        use ciris_persist::ask::audience::{may_receive, MayReceive};
        let stranger = ciris_persist::federation::edition2::fixture_genesis::identity_ref_of(0x7E);
        let m = may_receive(dir.as_ref(), &RowId(one.object_id), &stranger)
            .await
            .expect("may_receive");
        assert_eq!(m, MayReceive::Yes, "a short successor goes to anyone");
    }
    // The same bundle as a row waiting on a voice (`pending_for`): listed for
    // a holder who has not voiced it, and not for the one who has or for a
    // key that is no holder.
    {
        use ciris_persist::ask::pending::PendingKind;
        use std::collections::BTreeSet;
        let asks = |seeds: &[u8]| -> BTreeSet<String> {
            seeds.iter().map(|s| identity_ref_of(*s)).collect()
        };
        let waiting = node.pending_for(&asks(&[2])).await.expect("pending_for");
        assert_eq!(
            waiting.len(),
            1,
            "listed for the second holder: {waiting:?}"
        );
        let w = &waiting[0];
        assert_eq!(w.row, RowId(one.object_id));
        assert_eq!(w.kind, PendingKind::SuccessorBundle { version: h.version });
        assert_eq!(w.voices_held, vec![identity_ref_of(1)]);
        assert_eq!(w.voices_needed, 2);
        assert_eq!(
            w.who_may_voice.iter().cloned().collect::<BTreeSet<_>>(),
            asks(&[2, 3]),
            "the holders who have not voiced"
        );
        for (seed, why) in [(1u8, "the holder who voiced it"), (0x7E, "no holder")] {
            assert!(
                node.pending_for(&asks(&[seed]))
                    .await
                    .expect("pending_for")
                    .is_empty(),
                "not listed for {why}"
            );
        }
    }

    // v63.4.0 -- handed on as pending: the voice kept for it, apart from the
    // counted set, with the rows it cites that the counted set does not carry
    // (the new seat's record and binding) named and not served.
    let set = set_of(&node).await;
    assert_eq!(
        set.pending.len(),
        1,
        "one pending bundle: {:?}",
        set.pending
    );
    let p = &set.pending[0];
    assert_eq!(p.object, RowId(one.object_id));
    assert_eq!(p.statements, one.voices, "the one voice, as it was offered");
    let new_seat = one.seats.iter().find(|x| x.seed == 13).expect("seat 13");
    let mut beyond = vec![
        RowId(new_seat.record.row_id),
        RowId(new_seat.binding.row_id),
    ];
    beyond.sort();
    assert_eq!(
        p.cites_beyond_items, beyond,
        "the rows only the pending bundle cites"
    );
    assert_eq!(set.uncounted, vec![RowId(one.object_id)]);
    assert!(set.pending_not_included.is_empty() && !set.truncated);
    assert!(
        set.items.iter().all(|i| i.object_id != Some(p.object)
            && !beyond.iter().any(|b| i.row == Some(*b))
            && !p.statements.contains(&i.bytes)),
        "nothing of the pending bundle is in the counted set"
    );

    // A second node with the same root. Offered the pending voice ALONE it
    // keeps nothing: it does not hold the new seat's rows.
    let alone = offer(&peer, &p.statements).await;
    assert!(
        alone.is_err(),
        "a pending voice without the rows it cites is not kept: {alone:?}"
    );
    // By a name that says "ask again" (CIRISEdge#1188): the offer waits on a
    // row, and a refusal for good has another.
    let why = alone.expect_err("refused").kind();
    assert_eq!(why, "federation_attester_key_unknown");
    assert!(peer.held_successors().await.expect("read").is_empty());
    assert!(set_of(&peer).await.pending.is_empty());
    // With the two rows beside it, the second node keeps the bundle short as
    // the first does, and hands on the same.
    let mut with_rows = vec![
        new_seat.record.statement.clone(),
        new_seat.binding.statement.clone(),
    ];
    with_rows.extend(p.statements.iter().cloned());
    offer(&peer, &with_rows)
        .await
        .expect("the second node keeps it short");
    assert_eq!(
        peer.held_successors().await.expect("read"),
        listed,
        "the second node holds the same short successor"
    );
    assert_eq!(set_of(&peer).await.pending, set.pending);
    assert_eq!(
        head_of(&peer).await,
        v1.object_id,
        "nothing changed in force"
    );

    // The second holder's voice, offered alone.
    let two = later_v2(v1, &[1, 2, 3], &[11, 12, 13], &[2]);
    assert_eq!(two.object_id, one.object_id, "one bundle, two voices");
    import(&node, &two).await;
    assert!(
        node.held_successors().await.expect("read").is_empty(),
        "the count is met: nothing is held short"
    );
    let head = genesis_in_force(dir.as_ref())
        .await
        .expect("in force")
        .head
        .expect("a head");
    assert_eq!(head.object_id, one.object_id, "the successor is in force");
    assert!(
        node.pending_for(
            &[1u8, 2, 3]
                .iter()
                .map(|s| identity_ref_of(*s))
                .collect::<std::collections::BTreeSet<String>>()
        )
        .await
        .expect("pending_for")
        .is_empty(),
        "the count is met: no voice is waited for"
    );

    // It counts now: nothing is pending, and the counted set carries the
    // bundle with both voices and the rows it cites. The second node, offered
    // the counted set, has its count met too.
    let set = set_of(&node).await;
    assert!(set.pending.is_empty() && set.uncounted.is_empty());
    let voices: Vec<&Vec<u8>> = set
        .items
        .iter()
        .filter(|i| i.object_id == Some(RowId(one.object_id)))
        .map(|i| &i.bytes)
        .collect();
    assert_eq!(voices.len(), 2, "both voices are in the counted set");
    assert!(
        beyond
            .iter()
            .all(|b| set.items.iter().any(|i| i.row == Some(*b))),
        "and so are the rows it cites"
    );
    let counted: Vec<Vec<u8>> = set.items.iter().map(|i| i.bytes.clone()).collect();
    offer(&peer, &counted)
        .await
        .expect("the second node takes the counted set");
    assert_eq!(
        head_of(&peer).await,
        one.object_id,
        "the successor is in force there too"
    );
    assert!(set_of(&peer).await.pending.is_empty());
    assert!(peer.held_successors().await.expect("read").is_empty());
}

/// The bound on what a node keeps short, and the bounds of the accord set
/// over what is pending.
async fn bounds(dsn: &str) {
    let node = node_on(0xD4, dsn).await;
    let v1 = bundle_v2();
    let holder = |seed: u8| identity_ref_of(seed);

    // Holder 2's lone voice on a successor of its own.
    let other = later_v2(v1, &[1, 2, 3], &[11], &[2]);
    import(&node, &other).await;

    // Holder 1 signs five different successors over the same predecessor,
    // one voice each. Four are kept.
    let mine: Vec<TestCeremonyV2> = [13u8, 14, 15, 16, 17]
        .iter()
        .map(|seat| later_v2(v1, &[1, 2, 3], &[11, 12, *seat], &[1]))
        .collect();
    for c in &mine[..HELD_VOICES_PER_KEY] {
        import(&node, c).await;
    }
    let listed = node.held_successors().await.expect("read");
    assert_eq!(
        listed.len(),
        HELD_VOICES_PER_KEY + 1,
        "four of holder 1 and one of holder 2: {listed:?}"
    );
    // The fifth replaces holder 1's oldest: every voice here states the same
    // instant, so the oldest is the least statement id.
    let oldest = mine[..HELD_VOICES_PER_KEY]
        .iter()
        .min_by_key(|c| statement_id_of(&c.voices[0]).expect("a statement id"))
        .expect("four");
    import(&node, &mine[HELD_VOICES_PER_KEY]).await;
    let listed = node.held_successors().await.expect("read");
    let objects: Vec<RowId> = listed.iter().map(|h| h.object).collect();
    assert_eq!(
        listed.len(),
        HELD_VOICES_PER_KEY + 1,
        "still four of holder 1 and one of holder 2: {listed:?}"
    );
    assert!(
        !objects.contains(&RowId(oldest.object_id)),
        "holder 1's oldest voice was replaced"
    );
    for c in mine
        .iter()
        .filter(|c| c.object_id != oldest.object_id)
        .chain([&other])
    {
        assert!(
            objects.contains(&RowId(c.object_id)),
            "every other one is still held"
        );
    }
    let of_other = listed
        .iter()
        .find(|h| h.object == RowId(other.object_id))
        .expect("holder 2's successor");
    assert_eq!(
        of_other.voices_held,
        vec![holder(2)],
        "another key's voice is untouched"
    );
    assert_eq!(
        listed
            .iter()
            .filter(|h| h.voices_held == vec![holder(1)])
            .count(),
        HELD_VOICES_PER_KEY
    );

    // What is handed on: the same bundles, in the same order, each with its
    // one voice.
    let set = set_of(&node).await;
    assert_eq!(
        set.pending.iter().map(|p| p.object).collect::<Vec<_>>(),
        objects
    );
    for p in &set.pending {
        let c = mine
            .iter()
            .chain([&other])
            .find(|c| RowId(c.object_id) == p.object)
            .expect("a successor of this test");
        assert_eq!(p.statements, c.voices);
    }
    assert!(set.pending_not_included.is_empty());
    let mut uncounted = set.uncounted.clone();
    uncounted.sort();
    let mut sorted = objects.clone();
    sorted.sort();
    assert_eq!(uncounted, sorted, "each pending bundle is named uncounted");

    // The bounds. What counts comes first and whole; the pending bundles
    // share what is left, each whole or not at all.
    let dir = node.federation_directory();
    let n = set.items.len();
    let bytes: usize = set.items.iter().map(|i| i.bytes.len()).sum();
    let exact = accord_set(dir.as_ref(), n, usize::MAX).await.expect("set");
    assert_eq!(exact.items, set.items, "the counted set fits its own count");
    assert!(!exact.truncated && exact.not_included.is_empty());
    assert!(
        exact.pending.is_empty(),
        "nothing is left for a pending bundle"
    );
    assert_eq!(exact.pending_not_included, objects);
    let two_more = accord_set(dir.as_ref(), n + 2, usize::MAX)
        .await
        .expect("set");
    assert_eq!(two_more.pending, set.pending[..2].to_vec());
    assert_eq!(two_more.pending_not_included, objects[2..].to_vec());
    let first = set.pending[0].statements[0].len();
    let by_bytes = accord_set(dir.as_ref(), usize::MAX, bytes + first)
        .await
        .expect("set");
    assert_eq!(by_bytes.items, set.items);
    assert_eq!(by_bytes.pending, set.pending[..1].to_vec());
    assert_eq!(by_bytes.pending_not_included, objects[1..].to_vec());
    // A counted set that does not fit leaves nothing for what is pending,
    // though one statement's room is left over (the first counted bundle has
    // more than one voice, so it is not included and nothing is spent).
    let short = accord_set(dir.as_ref(), 1, usize::MAX).await.expect("set");
    assert!(short.truncated && short.items.is_empty());
    assert!(
        short.pending.is_empty(),
        "a truncated counted set hands on nothing pending"
    );
    assert_eq!(short.pending_not_included, objects);
}

/// A pending bundle that does not fit the bounds is skipped and the next is
/// tried. Under a root of five holders a successor needs three voices, so one
/// is held short with two voices and another with one.
async fn skipped(dsn: &str) {
    let node = node_on(0xD6, dsn).await;
    let v1 = bundle_v2();
    let five = [1u8, 2, 3, 4, 5];
    let v2 = later_v2(v1, &five, &[11, 12], &[1, 2, 4, 5]);
    import(&node, &v2).await;
    assert_eq!(
        head_of(&node).await,
        v2.object_id,
        "the five-holder root is in force"
    );
    // Two successors over it. The one that is listed first is given two
    // voices, the other one: the order is by object id, which no signer
    // changes.
    let object = |seats: &[u8]| later_v2(&v2, &five, seats, &[1]).object_id;
    let (x, y) = ([11u8, 12, 13], [11u8, 12, 14]);
    let (first, second) = if object(&x) < object(&y) {
        (x, y)
    } else {
        (y, x)
    };
    let two_voices = later_v2(&v2, &five, &first, &[1, 2]);
    let one_voice = later_v2(&v2, &five, &second, &[3]);
    import(&node, &two_voices).await;
    import(&node, &one_voice).await;
    let listed = node.held_successors().await.expect("read");
    assert_eq!(listed.len(), 2, "two short successors: {listed:?}");
    assert!(listed.iter().all(|h| h.voices_needed == 3));

    let set = set_of(&node).await;
    assert_eq!(
        set.pending.iter().map(|p| p.object).collect::<Vec<_>>(),
        vec![RowId(two_voices.object_id), RowId(one_voice.object_id)]
    );
    let mut by_id = two_voices.voices.clone();
    by_id.sort_by_key(|v| statement_id_of(v).expect("a statement id"));
    assert_eq!(
        set.pending[0].statements, by_id,
        "both kept voices, by statement id"
    );
    assert_eq!(set.pending[1].statements, one_voice.voices);

    // One statement's room after the counted set: the two-voice bundle does
    // not fit, the one-voice bundle after it does.
    let dir = node.federation_directory();
    let tight = accord_set(dir.as_ref(), set.items.len() + 1, usize::MAX)
        .await
        .expect("set");
    assert_eq!(tight.items, set.items);
    assert!(!tight.truncated);
    assert_eq!(tight.pending, vec![set.pending[1].clone()]);
    assert_eq!(
        tight.pending_not_included,
        vec![RowId(two_voices.object_id)]
    );
}

/// The voices a node does not keep short.
async fn voices_not_kept(dsn: &str) {
    let node = node_on(0xD5, dsn).await;
    let v1 = bundle_v2();
    let nothing_held = |what: &'static str| {
        let node = &node;
        async move {
            assert!(
                node.held_successors().await.expect("read").is_empty(),
                "{what}: nothing is held short"
            );
            let set = set_of(node).await;
            assert!(
                set.pending.is_empty() && set.uncounted.is_empty(),
                "{what}: nothing is pending"
            );
            assert_eq!(head_of(node).await, v1.object_id, "{what}: in force");
        }
    };

    // A key the predecessor does not seat signs a successor alone: refused by
    // name, nothing kept.
    let stranger = later_v2(v1, &[1, 2, 3], &[11, 12], &[9]);
    let refused = offer(&node, &offer_of(&stranger))
        .await
        .expect_err("a stranger's voice is refused");
    assert!(
        refused.to_string().contains("statement_no_role"),
        "refused by name: {refused}"
    );
    nothing_held("a stranger's voice").await;

    // A holder the bundle ADDS signs it alone: its voice cannot be judged
    // against the predecessor, so it is not kept short.
    let added = later_v2(v1, &[1, 2, 3, 4], &[11, 12], &[4]);
    let waits = offer(&node, &offer_of(&added)).await;
    assert!(
        waits.is_err(),
        "an added holder's lone voice is not kept: {waits:?}"
    );
    nothing_held("an added holder's lone voice").await;

    // A seated holder and a stranger sign the same successor: the holder's
    // voice is kept and handed on, the stranger's is not.
    let both = later_v2(v1, &[1, 2, 3], &[11, 12], &[1, 9]);
    assert_eq!(both.object_id, stranger.object_id, "the same bundle");
    offer(&node, &offer_of(&both))
        .await
        .expect("the holder's voice is kept");
    let listed = node.held_successors().await.expect("read");
    assert_eq!(listed.len(), 1, "one short successor: {listed:?}");
    assert_eq!(listed[0].voices_held, vec![identity_ref_of(1)]);
    let set = set_of(&node).await;
    assert_eq!(set.pending.len(), 1);
    assert_eq!(
        set.pending[0].statements,
        vec![both.voices[0].clone()],
        "only the seated holder's voice is handed on"
    );
    assert!(
        set.pending[0].cites_beyond_items.is_empty(),
        "it cites nothing the counted set does not carry"
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_short_successor_is_listed_until_its_count_is_met() {
    world("sqlite::memory:", "sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_short_successor_is_listed_until_its_count_is_met() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let (dsn_peer, base_peer, name_peer) = fresh_pg::fresh_pg().await.expect("a second database");
    world(&dsn, &dsn_peer).await;
    fresh_pg::drop_pg(&base, &name).await;
    fresh_pg::drop_pg(&base_peer, &name_peer).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_four_short_voices_per_key_and_the_set_bounds_what_is_pending() {
    bounds("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_four_short_voices_per_key_and_the_set_bounds_what_is_pending() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    bounds(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_pending_bundle_that_does_not_fit_is_skipped() {
    skipped("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_pending_bundle_that_does_not_fit_is_skipped() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    skipped(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_voice_that_cannot_count_is_not_kept_short() {
    voices_not_kept("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_voice_that_cannot_count_is_not_kept_short() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    voices_not_kept(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}
