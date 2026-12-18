//! A withdrawal of an owner binding whose past is not all held makes the
//! owner reading wait, naming the missing row, only when the owner or the
//! node itself signed it. A withdrawal by anyone else changes nothing and
//! nothing waits. When the missing row arrives the binding is ended. Both
//! backends; postgres runs when `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(feature = "sqlite")]

#[macro_use]
#[path = "common/unread_world.rs"]
mod unread_world;

use ciris_persist::ask::accord_root::owner_of;
use ciris_persist::ask::produce::{claim_withdraw, further_voice, owner_binding, BindingScope};
use ciris_persist::federation::edition2::emit::family_of_statement;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::Engine;
use unread_world::{person, put, redraft, sign, with_also_cites, Person};

/// The owner reading of `node`: its owner, or the wait printed.
async fn read(e: &Engine, node: &str) -> Result<Option<String>, String> {
    let dir = e.federation_directory();
    owner_of(
        dir.as_ref(),
        node,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .map(|r| r.owner)
    .map_err(|e| e.to_string())
}

struct Scene {
    owner: Person,
    node: Person,
    stranger: Person,
    store: Engine,
    binding: Vec<u8>,
    id: RowId,
}

async fn scene(dsn: &str) -> Scene {
    let owner = person(dsn).await;
    let node = person(dsn).await;
    let stranger = person(dsn).await;
    let store = node.engine.clone();
    for p in [&owner, &node] {
        put(&store, &p.record, "a key record").await;
    }
    let d = owner_binding(
        &owner.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        500,
    )
    .expect("binding");
    let binding = sign(&owner, &d).await;
    let by_node = sign(&node, &further_voice(&binding, &node.pen).expect("voice")).await;
    put(&store, &binding, "the owner's statement").await;
    let id = put(&store, &by_node, "the node's voice").await;
    assert_eq!(
        read(&store, &node.pen.iss).await,
        Ok(Some(owner.pen.iss.clone())),
        "the owner owns the node"
    );
    Scene {
        owner,
        node,
        stranger,
        store,
        binding,
        id,
    }
}

/// `who`'s withdrawal of the binding, whose past also cites `gap`.
async fn withdrawal(s: &Scene, who: &Person, gap: [u8; 32]) -> Vec<u8> {
    let d = claim_withdraw(&who.pen, &s.binding, Some(&s.id.0), 900).expect("draft");
    let (family, _) = family_of_statement(&s.binding).expect("family");
    let d = redraft(&who.pen, &d, &s.node.pen.iss, "withdraws", &family, |m| {
        with_also_cites(m, &[gap])
    });
    sign(who, &d).await
}

/// The owner's or the node's withdrawal with a past that is not held: the
/// reading waits and names the missing row; when it arrives, no owner.
async fn the_owner_and_the_node_make_the_reading_wait(dsn: &str) {
    for by_owner in [true, false] {
        let s = scene(dsn).await;
        let who = if by_owner { &s.owner } else { &s.node };
        let missing = RowId::of_statement(&s.stranger.record).expect("row id");
        let st = withdrawal(&s, who, missing.0).await;
        put(&s.store, &st, "the withdrawal").await;
        let text = read(&s.store, &s.node.pen.iss)
            .await
            .expect_err("the reading waits");
        assert!(
            text.contains(&format!("{missing:?}")),
            "by owner {by_owner}: it names the missing row: {text}"
        );
        put(&s.store, &s.stranger.record, "the missing row arrives").await;
        assert_eq!(
            read(&s.store, &s.node.pen.iss).await,
            Ok(None),
            "by owner {by_owner}: no owner once the past is held"
        );
    }
}

/// A stranger's withdrawal with a past that is not held changes nothing, and
/// nothing waits.
async fn a_stranger_holds_up_no_node(dsn: &str) {
    let s = scene(dsn).await;
    put(&s.store, &s.stranger.record, "the stranger's record").await;
    let st = withdrawal(&s, &s.stranger, [0x5a; 32]).await;
    let _ = s.store.put_edition2_statement(&st, None).await;
    assert_eq!(
        read(&s.store, &s.node.pen.iss).await,
        Ok(Some(s.owner.pen.iss.clone())),
        "the owner stands and nothing waits"
    );
}

both!(
    sqlite_the_owner_and_the_node_make_the_reading_wait,
    postgres_the_owner_and_the_node_make_the_reading_wait,
    the_owner_and_the_node_make_the_reading_wait
);
both!(
    sqlite_a_stranger_holds_up_no_node,
    postgres_a_stranger_holds_up_no_node,
    a_stranger_holds_up_no_node
);
