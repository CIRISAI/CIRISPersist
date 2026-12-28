//! What [`super::authority::speaks_for`] answers for a row signed as an agent
//! by a further key of it: yes, no and not told yet, each told apart (from
//! outside, a no and a wait are both a row that does not count).

#[path = "../../tests/common/agent_scene.rs"]
mod agent_scene;
#[path = "../../tests/common/erase_scene.rs"]
mod erase_scene;

use super::authority::{speaks_for, Speaks};
use crate::ask::occurrence_plan::OwedScope;
use crate::ask::produce::{revoke_key, revoke_owner_binding, GrantPlacement, KeyRevocation};
use crate::ask::rows::decode_statement;
use crate::present::PRow;
use crate::Engine;
use agent_scene::*;
use erase_scene::*;

/// The answer for `st`, a statement that need not be held.
async fn ask(s: &Engine, st: &[u8]) -> Speaks {
    let row = PRow::from_voices(&[decode_statement(st).expect("decodes")], &[None])
        .expect("the row is presented");
    let v = row.voices[0].clone();
    let dir = s.federation_directory();
    speaks_for(dir.as_ref(), &row, &v.key, &v.iss, &[])
        .await
        .expect("read")
}

fn told(what: &str, got: &Speaks, want: &str) {
    let is = match got {
        Speaks::Yes { .. } => "yes",
        Speaks::No => "no",
        Speaks::NotYet { .. } => "not yet",
    };
    assert_eq!(is, want, "{what}: {got:?}");
}

/// The keys of `w` on a store that holds the adding of the further key.
async fn working(w: &World, s: &Engine) -> Vec<Vec<u8>> {
    w.settle(s).await;
    let added = w.added(s).await;
    hold(s, &added).await;
    added
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_owner_adds_ends_and_adds_again() {
    let w = world().await;
    let s = &w.n1.engine;
    let pen = as_identity(&w.a2, &w.a);
    w.settle(s).await;
    let party = w.a.pen.iss.clone();
    let yes = Speaks::Yes { party };
    let added = w.added(s).await;
    let on = [id_of(&added[1])];
    let first = config_on(&w.a2, &pen, "first", None, &on, ADDED + 1).await;
    told(
        "before the adding is held",
        &ask(s, &first).await,
        "not yet",
    );
    hold(s, &added).await;
    assert_eq!(ask(s, &first).await, yes);
    let own = config_on(&w.a, &w.a.pen, "own", None, &[], ADDED + 1).await;
    assert_eq!(ask(s, &own).await, yes, "the agent's own key");
    let early = config_on(&w.a2, &pen, "early", None, &on, ADDED - 1).await;
    told("dated before the adding", &ask(s, &early).await, "not yet");
    hold(s, std::slice::from_ref(&first)).await;

    let ends = end_key(s, (&w.p, &w.p.pen), &w.a, &w.a2, 3_000)
        .await
        .expect("ends");
    hold(s, &ends).await;
    assert_eq!(ask(s, &first).await, yes, "the eviction names it");
    let late = config_on(&w.a2, &pen, "late", None, &on, 3_001).await;
    told("signed after the eviction", &ask(s, &late).await, "no");

    let at = OwedScope::SelfScope;
    let again = add_key(s, (&w.p, &w.p.pen), &w.a, &w.a2, &at, 3_010)
        .await
        .expect("again");
    let returned = [id_of(&again[1])];
    let anew = config_on(&w.a2, &pen, "anew", None, &returned, 3_011).await;
    told("on an adding not held", &ask(s, &anew).await, "not yet");
    hold(s, &again).await;
    assert_eq!(ask(s, &anew).await, yes, "on its new place");
    told("on its old place", &ask(s, &late).await, "no");
    assert_eq!(ask(s, &first).await, yes, "from before the eviction");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_eviction_by_a_device_not_known_here() {
    let w = world().await;
    let s = &w.n1.engine;
    let added = working(&w, s).await;
    let pen = as_identity(&w.a2, &w.a);
    let row = config_on(&w.a2, &pen, "row", None, &[id_of(&added[1])], 3_001).await;
    // Another node of the owner, where the owner's device is known, ends it.
    let there = &w.n2.engine;
    working(&w, there).await;
    add_device_at(there, &w.p, &w.d, 600, true, None).await;
    let by_d = as_identity(&w.d, &w.p);
    let ends = end_key(there, (&w.d, &by_d), &w.a, &w.a2, 3_000)
        .await
        .expect("the owner's device ends the key");
    hold(s, &ends).await;
    told(
        "an eviction whose signer is not known",
        &ask(s, &row).await,
        "yes",
    );
    add_device_at(s, &w.p, &w.d, 600, true, None).await;
    told("the device is the owner's", &ask(s, &row).await, "no");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_key_or_the_owner_goes() {
    let w = world().await;
    let pen = as_identity(&w.a2, &w.a);
    let revocation = |key: &str, after: Option<u64>| KeyRevocation {
        revoked_key: Box::leak(key.to_owned().into_boxed_str()),
        revoked_after_ms: after,
        placement: GrantPlacement::SelfScope,
        cites: &[],
        trusted_through: &[],
        asserted_at_ms: 3_000,
    };

    let s = &w.n1.engine;
    let added = working(&w, s).await;
    let row = config_on(&w.a2, &pen, "row", None, &[id_of(&added[1])], 3_001).await;
    let d = revoke_key(&w.a2.pen, &revocation(&w.a2.pen.iss, None)).expect("draft");
    hold(s, &[sign(&w.a2, &d).await]).await;
    told("the key revoked itself", &ask(s, &row).await, "no");

    let s = &w.n2.engine;
    working(&w, s).await;
    let binding = id_of(&w.agent_bound().await[0]).0;
    let d =
        revoke_owner_binding(&w.p.pen, &revocation(&w.a.pen.iss, None), &binding).expect("draft");
    hold(s, &[sign(&w.p, &d).await]).await;
    told("the agent has no owner", &ask(s, &row).await, "no");
}
