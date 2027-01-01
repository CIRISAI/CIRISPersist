//! **An agent that runs in several places** (CC 3.3.6, CC 2.6.1.7): each place
//! has its own store and its own key, the owner adds every further key under
//! the agent, and what any of them signs as the agent is the agent's.
#![cfg(feature = "sqlite")]

#[path = "common/agent_scene.rs"]
mod agent_scene;
#[path = "common/erase_scene.rs"]
mod erase_scene;

use agent_scene::*;
use ciris_persist::ask::admit::{voice_reading, VoiceReading};
use ciris_persist::ask::agent_keys::{keys_of_agent, scopes_owed};
use ciris_persist::ask::audience::MayReceive;
use ciris_persist::ask::occurrence_plan::OwedScope;
use ciris_persist::ask::produce::{owner_binding, BindingScope};
use ciris_persist::federation::edition2::occurrence::{bind_draft, BindTerms};
use ciris_persist::Engine;
use erase_scene::*;
use std::collections::BTreeSet;

impl World {
    /// What the owner states when the agent's further key is added, written by
    /// hand so that a test can state it otherwise.
    async fn terms(&self) -> BindTerms {
        BindTerms {
            author: self.p.pen.iss.clone(),
            identity_key_id: self.a.pen.iss.clone(),
            occurrence_key_id: self.a2.pen.iss.clone(),
            device_class: "agent".into(),
            asserted_at_ms: ADDED,
            head: Some(id_of(&self.a.record)),
            cites: vec![id_of(&self.agent_bound().await[0])],
            cohort_scope: Some("self".into()),
            ..BindTerms::default()
        }
    }

    /// The further key's own statement over `t`, then `author`'s.
    async fn added_by(&self, t: &BindTerms, author: &Person) -> Vec<Vec<u8>> {
        let own = bind_draft(t, &self.a2.pen.iss).expect("own voice");
        let by_author = bind_draft(t, &author.pen.iss).expect("author's voice");
        vec![sign(&self.a2, &own).await, sign(author, &by_author).await]
    }
}

/// The owner adds the key: what it signs as the agent is the agent's, and
/// goes where the agent's own rows go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_the_owner_added_speaks_as_the_agent() {
    let w = world().await;
    let s = &w.n1.engine;
    w.settle(s).await;
    let occurrence = w.added(s).await;
    hold(s, &occurrence).await;

    let row = w.sets(s, &w.a2, "adapter", ADDED + 1).await;
    hold(s, std::slice::from_ref(&row)).await;

    assert!(is_read(s, &occurrence[1]).await, "the occurrence reads");
    assert!(
        is_read(s, &row).await,
        "what the key signs as the agent reads"
    );
    assert_eq!(setting(s, &w.a, "adapter").await, Set::InForce(id_of(&row)));
    assert_eq!(signs_as(s, &w.a2).await, Some(w.a.pen.iss.clone()));
    assert_eq!(
        signs_as(s, &w.a).await,
        None,
        "the agent's own key is itself"
    );

    let dir = s.federation_directory();
    let keys = keys_of_agent(dir.as_ref(), &w.a.pen.iss, ADDED + 1)
        .await
        .expect("the agent's keys");
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].key, w.a2.pen.iss);
    assert_eq!(keys[0].occurrence, id_of(&occurrence[1]));
    assert!(keys[0].live && keys[0].ended_by.is_empty());

    for (what, st) in [
        ("the occurrence", &occurrence[1]),
        ("the row", &row),
        ("the key's own record", &w.a2.record),
    ] {
        assert_eq!(
            served(s, &id_of(st), &w.n2).await,
            MayReceive::Yes,
            "{what} goes to the owner's other node"
        );
    }
    for (what, st) in [("the occurrence", &occurrence[1]), ("the row", &row)] {
        assert_eq!(
            served(s, &id_of(st), &w.z).await,
            MayReceive::No,
            "{what} does not go to a stranger's node"
        );
    }
}

/// A further device of the owner adds the key as the owner's first key does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_of_the_owner_adds_the_key() {
    let w = world().await;
    let s = &w.n1.engine;
    w.settle(s).await;
    add_device_at(s, &w.p, &w.d, 600, true, None).await;
    let pen = as_identity(&w.d, &w.p);
    let occurrence = add_key(s, (&w.d, &pen), &w.a, &w.a2, &OwedScope::SelfScope, ADDED)
        .await
        .expect("the owner's device adds the key");
    hold(s, &occurrence).await;
    let row = w.sets(s, &w.a2, "adapter", ADDED + 1).await;
    hold(s, std::slice::from_ref(&row)).await;
    assert_eq!(setting(s, &w.a, "adapter").await, Set::InForce(id_of(&row)));
}

/// So does the binding that makes the agent the owner's, where only a further
/// device of theirs is at hand to sign it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_of_the_owner_binds_the_agent() {
    let w = world().await;
    let s = &w.n1.engine;
    hold(s, &w.records().await).await;
    add_device_at(s, &w.p, &w.d, 600, true, None).await;
    let pen = as_identity(&w.d, &w.p);
    let scopes = ["infra:serve".to_owned()];
    let binding = owner_binding(&pen, &w.a.pen.iss, &scopes, &BindingScope::SelfScope, 700);
    let by_device = sign(&w.d, &binding.expect("the binding")).await;
    let by_agent = also_by(&w.a, &by_device).await;
    hold(s, &[by_device, by_agent]).await;
    let dir = s.federation_directory();
    assert_eq!(
        scopes_owed(dir.as_ref(), &w.a.pen.iss).await.expect("read"),
        BTreeSet::from([OwedScope::SelfScope]),
        "the agent is owned"
    );
    let occurrence = add_key(s, (&w.d, &pen), &w.a, &w.a2, &OwedScope::SelfScope, ADDED)
        .await
        .expect("the owner's device adds the key");
    hold(s, &occurrence).await;
    let row = w.sets(s, &w.a2, "adapter", ADDED + 1).await;
    hold(s, std::slice::from_ref(&row)).await;
    assert_eq!(setting(s, &w.a, "adapter").await, Set::InForce(id_of(&row)));
}

/// Nobody but the agent's owner adds a key to it, and only as the text has it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nobody_else_adds_a_key() {
    let w = world().await;
    let good = w.terms().await;
    let by = |p: &Person| BindTerms {
        author: p.pen.iss.clone(),
        ..good.clone()
    };
    let another_class = BindTerms {
        device_class: "server".into(),
        ..good.clone()
    };
    let ended = BindTerms {
        valid_until_ms: Some(ADDED + 1),
        ..good.clone()
    };
    let owned = w.agent_bound().await;
    let (own, by_owner) = {
        let mut both = w.added_by(&good, &w.p).await;
        let by_owner = both.remove(1);
        (both.remove(0), by_owner)
    };
    // What is held beside the records, and whether the key may count.
    let cases: Vec<(&str, Vec<Vec<u8>>, bool)> = vec![
        (
            "the owner",
            [owned.clone(), w.added_by(&good, &w.p).await].concat(),
            true,
        ),
        (
            "the agent itself",
            [owned.clone(), w.added_by(&by(&w.a), &w.a).await].concat(),
            false,
        ),
        (
            "a stranger",
            [owned.clone(), w.added_by(&by(&w.q), &w.q).await].concat(),
            false,
        ),
        (
            "another device class",
            [owned.clone(), w.added_by(&another_class, &w.p).await].concat(),
            false,
        ),
        (
            "a term that is over",
            [owned.clone(), w.added_by(&ended, &w.p).await].concat(),
            false,
        ),
        (
            "without the key's own statement",
            [owned.clone(), vec![by_owner.clone()]].concat(),
            false,
        ),
        (
            "without the owner's statement",
            [owned.clone(), vec![own.clone()]].concat(),
            false,
        ),
        (
            "no owner binding held",
            vec![own.clone(), by_owner.clone()],
            false,
        ),
        (
            "an owner binding the agent has not stated",
            vec![owned[0].clone(), own.clone(), by_owner.clone()],
            false,
        ),
    ];
    for (n, (what, held, counts)) in cases.into_iter().enumerate() {
        let store = person(0x40 + u8::try_from(n).expect("few"), M).await;
        let s = &store.engine;
        hold(s, &w.records().await).await;
        hold(s, &held).await;
        let pen = as_identity(&w.a2, &w.a);
        let row = config_on(&w.a2, &pen, "adapter", None, &[], ADDED + 1).await;
        hold(s, std::slice::from_ref(&row)).await;
        assert_eq!(is_read(s, &row).await, counts, "{what}: the row reads");
        let (set, whose) = if counts {
            (Set::InForce(id_of(&row)), Some(w.a.pen.iss.clone()))
        } else {
            (Set::Nothing, None)
        };
        assert_eq!(setting(s, &w.a, "adapter").await, set, "{what}");
        assert_eq!(signs_as(s, &w.a2).await, whose, "{what}");
    }
}

/// The row that adds a key names the owner binding it stands on (CC 2.6.1.7): one
/// that names none, or names another row, adds nothing, though the binding is
/// held. A later row that names it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_binding_has_to_be_named() {
    let w = world().await;
    let good = w.terms().await;
    let of_the_node = owns(&w.p, &w.n2, BindingScope::Federation, BOUND).await;
    for (n, (what, cites)) in [
        ("no binding named", Vec::new()),
        ("another node's binding named", vec![id_of(&of_the_node[0])]),
    ]
    .into_iter()
    .enumerate()
    {
        let store = person(0x60 + u8::try_from(n).expect("few"), M).await;
        let s = &store.engine;
        w.settle(s).await;
        let t = BindTerms {
            cites,
            ..good.clone()
        };
        hold(s, &w.added_by(&t, &w.p).await).await;
        hold(s, &of_the_node).await;
        assert_eq!(signs_as(s, &w.a2).await, None, "{what}");
        hold(s, &w.added_by(&good, &w.p).await).await;
        assert_eq!(
            signs_as(s, &w.a2).await,
            Some(w.a.pen.iss.clone()),
            "{what}, and then the one that names it"
        );
    }
}

/// The rows arrive in any order: what a key signed counts once the rows that
/// add it are held, and until then its proof is read as waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_rows_arrive_in_any_order() {
    let w = world().await;
    let made = person(0x70, M).await;
    w.settle(&made.engine).await;
    let added = w.added(&made.engine).await;
    hold(&made.engine, &added).await;
    let row = w.sets(&made.engine, &w.a2, "adapter", ADDED + 1).await;
    let bound = w.agent_bound().await;
    let one = |st: &Vec<u8>| vec![st.clone()];
    let orders: Vec<(&str, Vec<Vec<Vec<u8>>>)> = vec![
        (
            "the binding last",
            vec![added.clone(), one(&row), bound.clone()],
        ),
        (
            "the occurrence last",
            vec![bound.clone(), one(&row), added.clone()],
        ),
        (
            "the row first",
            vec![one(&row), added.clone(), bound.clone()],
        ),
        (
            "one statement at a time, the owner's last",
            vec![
                one(&row),
                one(&added[0]),
                one(&bound[1]),
                one(&bound[0]),
                one(&added[1]),
            ],
        ),
        (
            "one statement at a time, the keys' own last",
            vec![
                one(&added[1]),
                one(&bound[0]),
                one(&row),
                one(&added[0]),
                one(&bound[1]),
            ],
        ),
    ];
    for (n, (what, lots)) in orders.into_iter().enumerate() {
        let store = person(0x50 + u8::try_from(n).expect("few"), M).await;
        let s = &store.engine;
        hold(s, &w.records().await).await;
        for (i, lot) in lots.iter().enumerate() {
            hold(s, lot).await;
            let whole = i + 1 == lots.len();
            let want = if whole {
                Set::InForce(id_of(&row))
            } else {
                Set::Nothing
            };
            assert_eq!(
                setting(s, &w.a, "adapter").await,
                want,
                "{what}: after lot {i}"
            );
            let dir = s.federation_directory();
            let read = voice_reading(dir.as_ref(), &row).await.expect("reading");
            assert_eq!(read == VoiceReading::Proven, whole, "{what}: {read:?}");
            assert!(
                whole || matches!(read, VoiceReading::Waiting(_)),
                "{what}: not proven is not refused: {read:?}"
            );
        }
        assert_eq!(
            signs_as(s, &w.a2).await,
            Some(w.a.pen.iss.clone()),
            "{what}"
        );
    }
}

/// The same with the records missing at first: a record that lands last lets
/// everything that waits for it count.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_that_lands_last_settles_the_rest() {
    let w = world().await;
    let made = person(0x71, M).await;
    w.settle(&made.engine).await;
    let added = w.added(&made.engine).await;
    hold(&made.engine, &added).await;
    let row = w.sets(&made.engine, &w.a2, "adapter", ADDED + 1).await;
    for (n, (what, last)) in [
        ("the owner's", &w.p.record),
        ("the agent's", &w.a.record),
        ("the further key's", &w.a2.record),
    ]
    .into_iter()
    .enumerate()
    {
        let store = person(0x78 + u8::try_from(n).expect("few"), M).await;
        let s = &store.engine;
        let mut rest = w.records().await;
        rest.retain(|st| st != last);
        hold(s, &rest).await;
        hold(s, &w.agent_bound().await).await;
        hold(s, &added).await;
        hold(s, std::slice::from_ref(&row)).await;
        let before = setting(s, &w.a, "adapter").await;
        assert!(
            matches!(before, Set::Nothing | Set::Waits),
            "{what} record is missing: {before:?}"
        );
        hold(s, std::slice::from_ref(last)).await;
        assert_eq!(
            setting(s, &w.a, "adapter").await,
            Set::InForce(id_of(&row)),
            "{what} record landed"
        );
    }
}

/// A key two agents have added signs as neither of them, until one ends it. The
/// producer writes no second adding.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_two_agents_have_added_signs_as_neither() {
    let w = world().await;
    let s = &w.n1.engine;
    w.settle(s).await;
    hold(s, &w.added(s).await).await;
    let other = typed_person(0x19, M, "agent").await;
    let bound = owns(&w.p, &other, BindingScope::SelfScope, BOUND).await;
    hold(s, std::slice::from_ref(&other.record)).await;
    hold(s, &bound).await;
    let (by_p, at) = ((&w.p, &w.p.pen), OwedScope::SelfScope);
    let twice = why(add_key(s, by_p, &other, &w.a2, &at, ADDED + 1).await);
    assert!(twice.contains("would sign as neither"), "{twice}");
    assert_eq!(signs_as(s, &w.a2).await, Some(w.a.pen.iss.clone()));

    // Two devices of the owner's that did not know of each other's rows.
    let t = BindTerms {
        identity_key_id: other.pen.iss.clone(),
        asserted_at_ms: ADDED + 1,
        head: Some(id_of(&other.record)),
        cites: vec![id_of(&bound[0])],
        ..w.terms().await
    };
    hold(s, &w.added_by(&t, &w.p).await).await;
    assert_eq!(signs_as(s, &w.a2).await, None);
    let ended = end_key(s, by_p, &other, &w.a2, ADDED + 2).await;
    hold(s, &ended.expect("ended at the other agent")).await;
    assert_eq!(signs_as(s, &w.a2).await, Some(w.a.pen.iss.clone()));
}

/// The producer writes no row a reader would not count, and says why.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_producer_refuses_what_would_not_count() {
    let w = world().await;
    let s = &w.n1.engine;
    hold(s, &w.records().await).await;
    let at = OwedScope::SelfScope;
    let by_p = (&w.p, &w.p.pen);
    let unowned = why(add_key(s, by_p, &w.a, &w.a2, &at, ADDED).await);
    assert!(unowned.contains("agent_occurrence_unowned"), "{unowned}");
    hold(s, &w.agent_bound().await).await;
    let by_q = why(add_key(s, (&w.q, &w.q.pen), &w.a, &w.a2, &at, ADDED).await);
    assert!(
        by_q.contains("agent_occurrence_not_owner_authored"),
        "{by_q}"
    );
    let by_a = why(add_key(s, (&w.a, &w.a.pen), &w.a, &w.a2, &at, ADDED).await);
    assert!(
        by_a.contains("agent_occurrence_not_owner_authored"),
        "{by_a}"
    );
    let a_node = why(add_key(s, by_p, &w.a, &w.n2, &at, ADDED).await);
    assert!(
        a_node.contains("no key record held says the added key"),
        "{a_node}"
    );
    let to_a_node = why(add_key(s, by_p, &w.n1, &w.a2, &at, ADDED).await);
    assert!(
        to_a_node.contains("says the identity is an agent's"),
        "{to_a_node}"
    );
    let wider = why(add_key(s, by_p, &w.a, &w.a2, &OwedScope::Federation, ADDED).await);
    assert!(wider.contains("no owner binding of the agent"), "{wider}");
    let nothing_to_end = why(end_key(s, by_p, &w.a, &w.a2, ADDED).await);
    assert!(
        nothing_to_end.contains("has not added the key"),
        "{nothing_to_end}"
    );

    // One agent, one list of keys: neither is an agent with places of its own
    // made a place of another, nor does a place get places.
    let third = typed_person(0x19, M, "agent").await;
    hold(s, std::slice::from_ref(&third.record)).await;
    hold(
        s,
        &owns_agent(&w.p, &w.a2, BindingScope::SelfScope, BOUND).await,
    )
    .await;
    let to_a2 = add_key(s, by_p, &w.a2, &third, &at, ADDED - 2).await;
    hold(s, &to_a2.expect("a place of the other agent")).await;
    let has_places = why(add_key(s, by_p, &w.a, &w.a2, &at, ADDED).await);
    assert!(
        has_places.contains("runs in other places too"),
        "{has_places}"
    );
    let ends = end_key(s, by_p, &w.a2, &third, ADDED - 1).await;
    hold(s, &ends.expect("that place is ended")).await;
    let other = world().await.n1.engine;
    hold(&other, &w.records().await).await;
    hold(&other, &w.agent_bound().await).await;
    hold(&other, &w.added(&other).await).await;
    hold(&other, std::slice::from_ref(&third.record)).await;
    hold(
        &other,
        &owns_agent(&w.p, &w.a2, BindingScope::SelfScope, BOUND).await,
    )
    .await;
    let to_a_place = why(add_key(&other, by_p, &w.a2, &third, &at, ADDED + 1).await);
    assert!(
        to_a_place.contains("the agent is itself a place of"),
        "{to_a_place}"
    );

    let owed = |s: &Engine| {
        let dir = s.federation_directory();
        let agent = w.a.pen.iss.clone();
        async move { scopes_owed(dir.as_ref(), &agent).await.expect("scopes") }
    };
    let (agent, key) = (&w.a.pen.iss, &w.a2.pen.iss);
    let placed = |s: &Engine| {
        let dir = s.federation_directory();
        async move {
            let keys = keys_of_agent(dir.as_ref(), agent, ADDED + 1).await;
            let mut keys = keys.expect("the agent's keys").into_iter();
            keys.find(|k| k.key == *key).map(|k| k.placed_at)
        }
    };
    assert_eq!(owed(s).await, BTreeSet::from([OwedScope::SelfScope]));
    // The owner announces the agent: the key is owed a row there too, and it
    // reads at a node that has nothing of the owner's `self`.
    hold(
        s,
        &owns_agent(&w.p, &w.a, BindingScope::Federation, BOUND + 1).await,
    )
    .await;
    assert_eq!(
        owed(s).await,
        BTreeSet::from([OwedScope::SelfScope, OwedScope::Federation])
    );
    let public = add_key(s, by_p, &w.a, &w.a2, &OwedScope::Federation, ADDED)
        .await
        .expect("a row at the federation");
    assert_eq!(placed(s).await, None, "not added yet");
    hold(s, &public).await;
    assert_eq!(
        served(s, &id_of(&public[1]), &w.z).await,
        MayReceive::Yes,
        "a row at the federation goes to everybody"
    );
    assert_eq!(
        placed(s).await,
        Some(BTreeSet::from([OwedScope::Federation]))
    );
    let own = add_key(s, by_p, &w.a, &w.a2, &at, ADDED + 1).await;
    hold(s, &own.expect("a row at self")).await;
    assert_eq!(placed(s).await, Some(owed(s).await), "nothing is owed");
}
