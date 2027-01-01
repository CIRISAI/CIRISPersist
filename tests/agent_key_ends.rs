//! **How a further key of an agent ends, and returns** (CC 3.3.6, CC 2.6.1.7,
//! CC 3.3.6.4): the owner evicts it, or it revokes itself. What it had signed
//! stands, what it signs afterwards does not, and nobody else ends it.
#![cfg(feature = "sqlite")]

#[path = "common/agent_scene.rs"]
mod agent_scene;
#[path = "common/big_stack.rs"]
mod big_stack;
#[path = "common/erase_scene.rs"]
mod erase_scene;

use agent_scene::*;
use ciris_persist::ask::agent_keys::{keys_of_agent, AgentKey};
use ciris_persist::ask::audience::MayReceive;
use ciris_persist::ask::occurrence_plan::OwedScope;
use ciris_persist::ask::party::{seating_cites, speaker_of, trusted_through_of};
use ciris_persist::ask::produce::{
    claim_withdraw, deferral_request_citing, deferral_response, evict_device, identity_amendment,
    revoke_key, BindingScope, DeferralAnswer, DeferralCell, Eviction, GrantPlacement,
    KeyRevocation, Pen,
};
use ciris_persist::ask::seats::AskError;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::Engine;
use erase_scene::*;

const ENDED: u64 = 3_000;

impl World {
    /// A store with the agent, its further key and one setting the key signed:
    /// the rows, the setting last.
    async fn working(&self, store: &Engine) -> (Vec<Vec<u8>>, Vec<u8>) {
        self.settle(store).await;
        let added = self.added(store).await;
        hold(store, &added).await;
        let before = self.sets(store, &self.a2, "before", ADDED + 1).await;
        hold(store, std::slice::from_ref(&before)).await;
        (added, before)
    }

    /// The owner's eviction of the further key, over what `store` holds.
    async fn ended(&self, store: &Engine) -> Vec<Vec<u8>> {
        end_key(store, (&self.p, &self.p.pen), &self.a, &self.a2, ENDED)
            .await
            .expect("the owner ends the key")
    }
}

async fn the_keys(store: &Engine, agent: &Person, now_ms: u64) -> Vec<AgentKey> {
    let dir = store.federation_directory();
    keys_of_agent(dir.as_ref(), &agent.pen.iss, now_ms)
        .await
        .expect("the agent's keys")
}

/// An eviction written by hand, by `by` for `author`.
async fn evicts(w: &World, by: &Person, author: &Pen, trusted: &[RowId]) -> Vec<u8> {
    evicts_citing(w, by, author, trusted, &[], ENDED).await
}

/// [`evicts`], at another time and with more rows that it names.
async fn evicts_citing(
    w: &World,
    by: &Person,
    author: &Pen,
    trusted: &[RowId],
    more: &[RowId],
    at: u64,
) -> Vec<u8> {
    let head = id_of(&w.a.record).0;
    let mut cites = vec![id_of(&w.agent_bound().await[0]).0];
    cites.extend(more.iter().map(|r| r.0));
    let trusted: Vec<[u8; 32]> = trusted.iter().map(|r| r.0).collect();
    let d = evict_device(
        author,
        &Eviction {
            placement: GrantPlacement::SelfScope,
            identity_key_id: &w.a.pen.iss,
            occurrence_key_id: &w.a2.pen.iss,
            author: Some(&author.iss),
            for_key_id: None,
            revoked_at_ms: at,
            effective_at_ms: at,
            head: &head,
            further_heads: &[],
            cites: &cites,
            trusted_through: &trusted,
            asserted_at_ms: at,
        },
    )
    .expect("eviction draft");
    sign(by, &d).await
}

/// The owner ends the key: what it signed stands, and what it signs next does
/// not, whatever date it states.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_eviction_ends_what_the_key_signs_next() {
    let w = world().await;
    let s = &w.n1.engine;
    let (added, before) = w.working(s).await;
    let ends = w.ended(s).await;
    assert_eq!(ends.len(), 1, "one row at the one cohort it was added at");
    hold(s, &ends).await;

    let pen = as_identity(&w.a2, &w.a);
    let on = [id_of(&added[1])];
    let after = config_on(&w.a2, &pen, "after", None, &on, ENDED + 1).await;
    let backdated = config_on(&w.a2, &pen, "backdated", None, &on, ADDED + 2).await;
    hold(s, &[after.clone(), backdated.clone()]).await;

    assert_eq!(
        setting(s, &w.a, "before").await,
        Set::InForce(id_of(&before))
    );
    assert_eq!(setting(s, &w.a, "after").await, Set::Nothing);
    assert_eq!(setting(s, &w.a, "backdated").await, Set::Nothing);
    assert_eq!(
        signs_as(s, &w.a2).await,
        None,
        "the key is no more the agent's"
    );
    let keys = the_keys(s, &w.a, ENDED + 1).await;
    assert_eq!(keys.len(), 1);
    assert!(!keys[0].live && keys[0].placed_at.is_empty());
    assert_eq!(keys[0].ended_by, vec![id_of(&ends[0])]);

    // The agent's own key goes on.
    let own = w.sets(s, &w.a, "own", ENDED + 2).await;
    hold(s, std::slice::from_ref(&own)).await;
    assert_eq!(setting(s, &w.a, "own").await, Set::InForce(id_of(&own)));

    // The end goes where the key's adding went.
    assert_eq!(served(s, &id_of(&ends[0]), &w.n2).await, MayReceive::Yes);
    assert_eq!(served(s, &id_of(&ends[0]), &w.z).await, MayReceive::No);
}

/// The answer is the same whichever of the end and the rows arrives first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_end_arrives_first_or_last() {
    let w = world().await;
    let made = &w.n1.engine;
    let (added, before) = w.working(made).await;
    let ends = w.ended(made).await;
    let pen = as_identity(&w.a2, &w.a);
    let on = [id_of(&added[1])];
    let after = config_on(&w.a2, &pen, "after", None, &on, ENDED + 1).await;
    let orders: [(&str, Vec<&[Vec<u8>]>); 3] = [
        (
            "the end first",
            vec![
                &ends,
                &added,
                std::slice::from_ref(&before),
                std::slice::from_ref(&after),
            ],
        ),
        (
            "the end last",
            vec![
                &added,
                std::slice::from_ref(&before),
                std::slice::from_ref(&after),
                &ends,
            ],
        ),
        (
            "the end between",
            vec![
                std::slice::from_ref(&after),
                &added,
                &ends,
                std::slice::from_ref(&before),
            ],
        ),
    ];
    for (n, (what, lots)) in orders.into_iter().enumerate() {
        let store = person(0x50 + u8::try_from(n).expect("few"), M).await;
        let s = &store.engine;
        w.settle(s).await;
        for lot in lots {
            hold(s, lot).await;
        }
        assert_eq!(
            setting(s, &w.a, "before").await,
            Set::InForce(id_of(&before)),
            "{what}"
        );
        assert_eq!(setting(s, &w.a, "after").await, Set::Nothing, "{what}");
        assert_eq!(signs_as(s, &w.a2).await, None, "{what}");
    }
}

/// A row the eviction does not name as trusted falls with the key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_row_the_end_does_not_name_falls() {
    let w = world().await;
    let s = &w.n1.engine;
    let (_, before) = w.working(s).await;
    assert_eq!(
        setting(s, &w.a, "before").await,
        Set::InForce(id_of(&before))
    );
    hold(s, &[evicts(&w, &w.p, &w.p.pen, &[]).await]).await;
    assert_eq!(setting(s, &w.a, "before").await, Set::Nothing);
}

/// The owner ended the key twice, and one of the two ends names a row that this
/// store does not hold. The other says by itself that what the key signs next
/// is nobody's word, whichever of them has the lesser id.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_end_that_waits_does_not_hide_one_that_decides() {
    let w = world().await;
    let decides = evicts(&w, &w.p, &w.p.pen, &[]).await;
    let (mut lesser, mut greater) = (None, None);
    for n in 1..60 {
        let nobody_has = [RowId([n; 32])];
        let at = ENDED + u64::from(n);
        let waits = evicts_citing(&w, &w.p, &w.p.pen, &[], &nobody_has, at).await;
        if id_of(&waits) < id_of(&decides) {
            lesser.get_or_insert(waits);
        } else {
            greater.get_or_insert(waits);
        }
        if lesser.is_some() && greater.is_some() {
            break;
        }
    }
    for (seed, waits) in [(0x60, lesser), (0x61, greater)] {
        let waits = waits.expect("one on each side");
        let store = person(seed, M).await;
        let s = &store.engine;
        let (added, _) = w.working(s).await;
        let pen = as_identity(&w.a2, &w.a);
        let on = [id_of(&added[1])];
        let after = config_on(&w.a2, &pen, "after", None, &on, ENDED + 100).await;
        hold(s, &[after.clone(), waits]).await;
        let dir = s.federation_directory();
        let alone = speaker_of(dir.as_ref(), &id_of(&after)).await;
        assert!(matches!(alone, Err(AskError::Waiting { .. })), "{alone:?}");
        hold(s, std::slice::from_ref(&decides)).await;
        assert_eq!(word_of(s, &after).await, None, "it is told now");
    }
}

/// Only the owner evicts: the agent, the key itself, another further key and a
/// stranger do not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nobody_else_evicts_the_key() {
    let w = world().await;
    let as_a = as_identity(&w.a2, &w.a);
    for (n, (what, by, author)) in [
        ("the agent", &w.a, &w.a.pen),
        ("the key as the agent", &w.a2, &as_a),
        ("the key itself", &w.a2, &w.a2.pen),
        ("a stranger", &w.q, &w.q.pen),
    ]
    .into_iter()
    .enumerate()
    {
        let store = person(0x40 + u8::try_from(n).expect("few"), M).await;
        let s = &store.engine;
        let (_, before) = w.working(s).await;
        let ev = evicts(&w, by, author, &[]).await;
        // The door may refuse such a row; where it keeps it, no reader counts it.
        let _ = s.put_edition2_statement(&ev, None).await;
        assert_eq!(
            setting(s, &w.a, "before").await,
            Set::InForce(id_of(&before)),
            "{what}"
        );
        assert_eq!(
            signs_as(s, &w.a2).await,
            Some(w.a.pen.iss.clone()),
            "{what}"
        );
    }
}

/// A voice of the agent, or of the key, on the owner's eviction changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_further_voice_does_not_undo_an_eviction() {
    let w = world().await;
    let s = &w.n1.engine;
    let (_, before) = w.working(s).await;
    let ends = w.ended(s).await;
    hold(s, &ends).await;
    for by in [&w.a, &w.a2] {
        let voice = also_by(by, &ends[0]).await;
        let _ = s.put_edition2_statement(&voice, None).await;
    }
    assert_eq!(signs_as(s, &w.a2).await, None);
    assert_eq!(
        setting(s, &w.a, "before").await,
        Set::InForce(id_of(&before))
    );
}

/// The owner adds the key again: what it signs on its new place counts, what
/// it signed in between does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_returns_by_a_later_adding() {
    let w = world().await;
    let s = &w.n1.engine;
    let (added, before) = w.working(s).await;
    hold(s, &w.ended(s).await).await;
    let pen = as_identity(&w.a2, &w.a);
    let between = config_on(&w.a2, &pen, "between", None, &[id_of(&added[1])], ENDED + 1).await;
    hold(s, std::slice::from_ref(&between)).await;

    let again = add_key(
        s,
        (&w.p, &w.p.pen),
        &w.a,
        &w.a2,
        &OwedScope::SelfScope,
        ENDED + 10,
    )
    .await
    .expect("the owner adds the key again");
    hold(s, &again).await;
    assert_eq!(signs_as(s, &w.a2).await, Some(w.a.pen.iss.clone()));
    let keys = the_keys(s, &w.a, ENDED + 10).await;
    assert!(keys[0].live && keys[0].occurrence == id_of(&again[1]));

    let after = w.sets(s, &w.a2, "after", ENDED + 11).await;
    let on_the_old = config_on(&w.a2, &pen, "old", None, &[id_of(&added[1])], ENDED + 12).await;
    hold(s, &[after.clone(), on_the_old]).await;
    assert_eq!(setting(s, &w.a, "after").await, Set::InForce(id_of(&after)));
    assert_eq!(
        setting(s, &w.a, "before").await,
        Set::InForce(id_of(&before))
    );
    assert_eq!(setting(s, &w.a, "between").await, Set::Nothing);
    assert_eq!(
        setting(s, &w.a, "old").await,
        Set::Nothing,
        "it names its old place"
    );
}

/// The key revokes itself: it is over for good, and the owner cannot add it
/// again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_ends_itself() {
    let w = world().await;
    let s = &w.n1.engine;
    let (added, before) = w.working(s).await;
    let dir = s.federation_directory();
    let trusted: Vec<[u8; 32]> = trusted_through_of(dir.as_ref(), &w.a2.pen.iss)
        .await
        .expect("the key's newest rows")
        .iter()
        .map(|r| r.0)
        .collect();
    let d = revoke_key(
        &w.a2.pen,
        &KeyRevocation {
            revoked_key: &w.a2.pen.iss,
            revoked_after_ms: Some(ENDED),
            placement: GrantPlacement::SelfScope,
            cites: &[id_of(&before).0],
            trusted_through: &trusted,
            asserted_at_ms: ENDED,
        },
    )
    .expect("revocation draft");
    let end = sign(&w.a2, &d).await;
    hold(s, std::slice::from_ref(&end)).await;
    let pen = as_identity(&w.a2, &w.a);
    let after = config_on(&w.a2, &pen, "after", None, &[id_of(&added[1])], ENDED + 1).await;
    let _ = s.put_edition2_statement(&after, None).await;
    assert_eq!(
        setting(s, &w.a, "before").await,
        Set::InForce(id_of(&before))
    );
    assert_eq!(setting(s, &w.a, "after").await, Set::Nothing);
    assert_eq!(signs_as(s, &w.a2).await, None);
    let again = why(add_key(
        s,
        (&w.p, &w.p.pen),
        &w.a,
        &w.a2,
        &OwedScope::SelfScope,
        ENDED + 10,
    )
    .await);
    assert!(again.contains("ended itself"), "{again}");
}

/// A new owner: the keys the old one added do not count, the old one has no more
/// say, and the new one cannot add them again, which would hold good what they
/// signed in between. A new key the new owner adds counts.
#[test]
fn a_new_owner_adds_new_keys() {
    big_stack::big(new_owner);
}

/// The same with each binding of the agent by the agent's own leaf.
#[test]
fn a_new_owner_adds_new_keys_by_the_agents_leaf() {
    big_stack::big(|| with_the_agents_leaf(new_owner()));
}

async fn new_owner() {
    let w = world().await;
    let s = &w.n1.engine;
    w.working(s).await;
    let by_p = w.agent_bound().await;
    let d = claim_withdraw(&w.p.pen, &by_p[0], None, ENDED).expect("the owner's end of it");
    let gone = sign(&w.p, &d).await;
    hold(s, std::slice::from_ref(&gone)).await;
    assert_eq!(signs_as(s, &w.a2).await, None, "no owner, no further key");
    assert_eq!(setting(s, &w.a, "before").await, Set::Nothing);

    hold(
        s,
        &owns_agent(&w.q, &w.a, BindingScope::SelfScope, ENDED + 10).await,
    )
    .await;
    assert_eq!(
        signs_as(s, &w.a2).await,
        None,
        "the old owner's word does not carry over"
    );
    let by_old = why(add_key(
        s,
        (&w.p, &w.p.pen),
        &w.a,
        &w.a2,
        &OwedScope::SelfScope,
        ENDED + 11,
    )
    .await);
    assert!(
        by_old.contains("agent_occurrence_not_owner_authored"),
        "{by_old}"
    );
    let again = why(add_key(
        s,
        (&w.q, &w.q.pen),
        &w.a,
        &w.a2,
        &OwedScope::SelfScope,
        ENDED + 12,
    )
    .await);
    assert!(again.contains("another owner"), "{again}");
    let a3 = typed_person(0x19, M, "agent").await;
    hold(s, std::slice::from_ref(&a3.record)).await;
    let added = add_key(
        s,
        (&w.q, &w.q.pen),
        &w.a,
        &a3,
        &OwedScope::SelfScope,
        ENDED + 13,
    )
    .await
    .expect("the new owner adds a new key");
    hold(s, &added).await;
    assert_eq!(signs_as(s, &a3).await, Some(w.a.pen.iss.clone()));
    assert_eq!(signs_as(s, &w.a2).await, None);
    assert_eq!(setting(s, &w.a, "before").await, Set::Nothing);
}

/// One key of the agent takes back what another signed; an ended key does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_key_withdraws_what_another_signed() {
    let w = world().await;
    let s = &w.n1.engine;
    let (_, _) = w.working(s).await;
    let of_a = w.sets(s, &w.a, "one", ADDED + 5).await;
    let of_a2 = w.sets(s, &w.a2, "two", ADDED + 5).await;
    let kept = w.sets(s, &w.a, "kept", ADDED + 5).await;
    hold(s, &[of_a.clone(), of_a2.clone(), kept.clone()]).await;
    let as_a = as_identity(&w.a2, &w.a);
    let by_a2 = claim_withdraw(&as_a, &of_a, None, ADDED + 6).expect("withdrawal");
    let by_a = claim_withdraw(&w.a.pen, &of_a2, None, ADDED + 6).expect("withdrawal");
    hold(s, &[sign(&w.a2, &by_a2).await, sign(&w.a, &by_a).await]).await;
    assert_eq!(
        setting(s, &w.a, "one").await,
        Set::Nothing,
        "the further key withdrew it"
    );
    assert_eq!(
        setting(s, &w.a, "two").await,
        Set::Nothing,
        "the first key withdrew it"
    );

    hold(s, &w.ended(s).await).await;
    let late = claim_withdraw(&as_a, &kept, None, ENDED + 1).expect("withdrawal");
    let _ = s
        .put_edition2_statement(&sign(&w.a2, &late).await, None)
        .await;
    assert_eq!(
        setting(s, &w.a, "kept").await,
        Set::InForce(id_of(&kept)),
        "an ended key withdraws nothing"
    );
}

async fn word_of(store: &Engine, statement: &[u8]) -> Option<String> {
    let dir = store.federation_directory();
    speaker_of(dir.as_ref(), &id_of(statement))
        .await
        .expect("whose word it is")
}

/// The agent asks by any of its keys, and changes itself by any of them: the
/// request names the row that added the key, the answer names the request and
/// the change the answer. A key's own word is its own, and an ended key's is
/// nobody's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn whose_word_a_row_is() {
    let w = world().await;
    let s = &w.n1.engine;
    w.working(s).await;
    let pen = as_identity(&w.a2, &w.a);
    let digest = [9; 32];
    let cell = DeferralCell::Steward;
    // A request by the further key, the owner's answer, and the change.
    let asks = async |ts: u64| {
        let dir = s.federation_directory();
        let on: Vec<[u8; 32]> = seating_cites(dir.as_ref(), &pen)
            .await
            .expect("what the key stands on")
            .iter()
            .map(|r| r.0)
            .collect();
        let d = deferral_request_citing(&pen, "d-1", &[7; 32], cell, ts, &on).expect("request");
        let request = sign(&w.a2, &d).await;
        let answer = DeferralAnswer::Approved {
            amendment_digest: Some(&digest),
        };
        let (agent, of) = (&w.a.pen.iss, id_of(&request).0);
        let d = deferral_response(&w.p.pen, agent, &of, None, "d-1", answer, cell, ts + 1);
        let response = sign(&w.p, &d.expect("response")).await;
        let by = id_of(&response).0;
        let d = identity_amendment(&pen, &digest, &by, None, cell, ts + 2).expect("amendment");
        let change = sign(&w.a2, &d).await;
        [request, response, change]
    };
    let whose = async |rows: &[Vec<u8>; 3]| {
        let [request, response, change] = rows;
        [
            word_of(s, request).await,
            word_of(s, response).await,
            word_of(s, change).await,
        ]
    };
    let (a, p) = (Some(w.a.pen.iss.clone()), Some(w.p.pen.iss.clone()));
    let rows = asks(ADDED + 2).await;
    hold(s, &rows).await;
    assert_eq!(whose(&rows).await, [a.clone(), p.clone(), a.clone()]);
    let itself = config_on(&w.a2, &w.a2.pen, "mine", None, &[], ADDED + 5).await;
    hold(s, std::slice::from_ref(&itself)).await;
    assert_eq!(word_of(s, &itself).await, Some(w.a2.pen.iss.clone()));

    let by_p = (&w.p, &w.p.pen);
    let ends = end_key_trusting(s, by_p, &w.a, &w.a2, Some(&[]), ENDED).await;
    hold(s, &ends.expect("the owner ends the key")).await;
    assert_eq!(whose(&rows).await, [None, p.clone(), None]);

    let at = OwedScope::SelfScope;
    let again = add_key(s, by_p, &w.a, &w.a2, &at, ENDED + 1).await;
    hold(s, &again.expect("the owner adds it again")).await;
    assert_eq!(whose(&rows).await, [None, p.clone(), None]);
    let later = asks(ENDED + 2).await;
    hold(s, &later).await;
    assert_eq!(whose(&later).await, [a.clone(), p, a]);

    let dir = s.federation_directory();
    let not_held = speaker_of(dir.as_ref(), &RowId([1; 32])).await;
    assert!(
        matches!(not_held, Err(AskError::Waiting { .. })),
        "{not_held:?}"
    );
}
