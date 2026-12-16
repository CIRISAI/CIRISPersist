//! v62.0.5 -- `Engine::community_trust_consent_for` over a real store, both
//! backends: the CAPTURE gate of the trace-sharing chain (CC 3.3.1
//! `consent:community_trust`). Every row is made by the PRODUCER
//! (`produce::consent_row`, `produce::claim_withdraw`), signed by its person's
//! own key and put through the statement door. The read is by CAUSAL PAST (the
//! Kernel's `consent_state` fold over capacity consent's plumbing): a
//! signer-chosen `asserted_at` orders nothing. Postgres runs on a database of
//! its own when `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    claim_withdraw, community_trust_grant, further_voice, owner_binding, BindingScope, ClaimScope,
    ConsentStatement, Pen,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

const DIM: &str = "consent:community_trust:v1";

fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn person(dsn: &str, ty: &str) -> Person {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "ct-consent").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("ct-consent-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("ct-consent".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &[ty], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
    }
}

async fn put(e: &Engine, st: &[u8]) -> RowId {
    e.put_edition2_statement(st, None).await.expect("kept");
    RowId::of_statement(st).expect("row id")
}

/// K, a node; W, its owner (a person); X, a stranger (another node).
struct World {
    k: Person,
    w: Person,
    x: Person,
    /// The owner binding of K by W.
    binding: RowId,
}

async fn world(dsn: &str) -> World {
    let k = person(dsn, "node").await;
    let w = person(dsn, "user").await;
    let x = person(dsn, "node").await;
    for (n, p) in [("k", &k), ("w", &w), ("x", &x)] {
        k.engine
            .put_edition2_statement(&p.record, None)
            .await
            .unwrap_or_else(|e| panic!("record {n}: {e:?}"));
    }
    let bd = owner_binding(
        &w.pen,
        &k.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        500,
    )
    .expect("binding");
    let o = w.engine.sign_draft(&bd).await.expect("sign");
    let n = k
        .engine
        .sign_draft(&further_voice(&o, &k.pen).expect("voice"))
        .await
        .expect("sign");
    let binding = put(&k.engine, &o).await;
    put(&k.engine, &n).await;
    World { k, w, x, binding }
}

/// A `consent:community_trust` grant ABOUT the node, signed by `by`, at the
/// signer-chosen instant `at`, stating the node, its owner and `agent` in
/// `subject_key_ids`. `refs`: `Some(prev)` names exactly that row; `None`
/// names nothing but the voice; `auto` takes the substrate's
/// `Engine::community_trust_refs` (voice, prev, cites).
async fn grant_with(
    w: &World,
    by: &Person,
    at: u64,
    prev: Option<RowId>,
    auto: bool,
    agent: Option<&str>,
) -> Vec<u8> {
    let refs =
        w.k.engine
            .community_trust_refs(&by.pen.iss, &w.k.pen.iss)
            .await
            .expect("the refs");
    let voice = refs.voice.map(|h| h.0);
    // The owner's grant names its live binding (R2). A stranger has none: it
    // names the owner's, the only binding there is.
    let head = (by.pen.iss != w.k.pen.iss).then(|| refs.head.unwrap_or(w.binding).0);
    let (prev, cites): (Option<[u8; 32]>, Vec<[u8; 32]>) = if auto {
        (
            refs.prev.map(|h| h.0),
            refs.cites.iter().map(|c| c.0).collect(),
        )
    } else {
        (prev.map(|p| p.0), Vec::new())
    };
    let d = community_trust_grant(
        &by.pen,
        &ConsentStatement {
            dimension: DIM,
            subject: &w.k.pen.iss,
            consent_scope: None,
            for_key: None,
            body: None,
            scope: ClaimScope::SelfCollective,
            valid_until_ms: None,
            replaces: None,
            head: head.as_ref(),
            voice: voice.as_ref(),
            prev: prev.as_ref(),
            cites: &cites,
            asserted_at_ms: at,
        },
        &w.w.pen.iss,
        agent,
    )
    .expect("the producer makes the row");
    by.engine.sign_draft(&d).await.expect("sign")
}

async fn grant(w: &World, by: &Person, at: u64, prev: Option<RowId>) -> Vec<u8> {
    grant_with(w, by, at, prev, false, None).await
}

/// `by` withdraws the grant statement `st` at the signer-chosen instant `at`.
async fn withdraw(by: &Person, st: &[u8], at: u64) -> Vec<u8> {
    let d = claim_withdraw(&by.pen, st, None, at).expect("withdraw");
    by.engine.sign_draft(&d).await.expect("sign")
}

/// The standing grant's row id as the read names it, or `None`.
async fn standing(w: &World) -> Option<String> {
    w.k.engine
        .community_trust_consent_for(&w.k.pen.iss)
        .await
        .expect("read")
        .map(|a| {
            assert_eq!(a.attested_key_id, w.k.pen.iss, "the row is about the node");
            a.attestation_id
        })
}

async fn none_then_node_grant(dsn: &str) {
    let w = world(dsn).await;
    assert_eq!(standing(&w).await, None, "no rows, no consent");
    let g = put(&w.k.engine, &grant(&w, &w.k, 1000, None).await).await;
    assert_eq!(standing(&w).await, Some(g.hex()), "the node's own grant");
}

async fn owner_grant(dsn: &str) {
    let w = world(dsn).await;
    let g = put(&w.k.engine, &grant(&w, &w.w, 1000, None).await).await;
    assert_eq!(standing(&w).await, Some(g.hex()), "the owner's grant");
}

async fn grant_then_withdrawal(dsn: &str) {
    let w = world(dsn).await;
    let gs = grant(&w, &w.k, 1000, None).await;
    put(&w.k.engine, &gs).await;
    assert!(standing(&w).await.is_some());
    put(&w.k.engine, &withdraw(&w.k, &gs, 2000).await).await;
    assert_eq!(standing(&w).await, None, "withdrawn");
    // The owner's own grant is withdrawn by the owner (same author).
    let w = world(dsn).await;
    let gs = grant(&w, &w.w, 1000, None).await;
    put(&w.k.engine, &gs).await;
    assert!(standing(&w).await.is_some());
    put(&w.k.engine, &withdraw(&w.w, &gs, 2000).await).await;
    assert_eq!(standing(&w).await, None, "withdrawn by the owner");
}

async fn fresh_grant_after_withdrawal(dsn: &str) {
    let w = world(dsn).await;
    let gs = grant(&w, &w.k, 1000, None).await;
    put(&w.k.engine, &gs).await;
    let ws = withdraw(&w.k, &gs, 2000).await;
    let wid = put(&w.k.engine, &ws).await;
    assert_eq!(standing(&w).await, None);
    // The fresh grant names the withdrawal it follows: it stands.
    let g2 = put(&w.k.engine, &grant(&w, &w.k, 3000, Some(wid)).await).await;
    assert_eq!(standing(&w).await, Some(g2.hex()), "the fresh grant");
    // A fresh grant that does NOT follow the withdrawal does not stand.
    let w = world(dsn).await;
    let gs = grant(&w, &w.k, 1000, None).await;
    put(&w.k.engine, &gs).await;
    put(&w.k.engine, &withdraw(&w.k, &gs, 2000).await).await;
    put(&w.k.engine, &grant(&w, &w.k, 3000, None).await).await;
    assert_eq!(
        standing(&w).await,
        None,
        "a grant not following the withdrawal stands on no instant"
    );
}

async fn stranger_grant_is_not_counted(dsn: &str) {
    let w = world(dsn).await;
    // The door may refuse a stranger's grant (attester_not_owner) or hold it;
    // either way the read counts none.
    let st = grant(&w, &w.x, 1000, None).await;
    let _ = w.k.engine.put_edition2_statement(&st, None).await;
    assert_eq!(standing(&w).await, None, "a stranger's grant");
    // ...and it does not displace the node's own.
    let g = put(&w.k.engine, &grant(&w, &w.k, 2000, None).await).await;
    assert_eq!(standing(&w).await, Some(g.hex()));
}

/// The signed instants lie: the withdrawal states an EARLIER `asserted_at`
/// than the grant it follows, and still ends it; a fresh grant stating an
/// instant before the withdrawal still stands where it follows it.
async fn causal_past_not_signed_instant(dsn: &str) {
    let w = world(dsn).await;
    let gs = grant(&w, &w.k, 9000, None).await;
    put(&w.k.engine, &gs).await;
    let ws = withdraw(&w.k, &gs, 1000).await;
    let wid = put(&w.k.engine, &ws).await;
    assert_eq!(
        standing(&w).await,
        None,
        "an earlier-dated withdrawal ends it"
    );
    let g2 = put(&w.k.engine, &grant(&w, &w.k, 500, Some(wid)).await).await;
    assert_eq!(
        standing(&w).await,
        Some(g2.hex()),
        "an earlier-dated fresh grant that follows the withdrawal stands"
    );
}

/// The owner withdraws the NODE's grant (CC 3.3.1: the owner can always
/// revoke it): the grant names the owner in `subject_key_ids`, so the
/// withdrawal is admitted (CC 2.4.1.1 rule 2).
async fn owner_withdraws_node_grant(dsn: &str) {
    let w = world(dsn).await;
    let gs = grant(&w, &w.k, 1000, None).await;
    put(&w.k.engine, &gs).await;
    assert!(standing(&w).await.is_some());
    put(&w.k.engine, &withdraw(&w.w, &gs, 2000).await).await;
    assert_eq!(
        standing(&w).await,
        None,
        "the owner withdrew the node's grant"
    );
    // With an agent key named as well, the owner still can.
    let w = world(dsn).await;
    let gs = grant_with(&w, &w.k, 1000, None, false, Some(&w.x.pen.iss)).await;
    put(&w.k.engine, &gs).await;
    put(&w.k.engine, &withdraw(&w.w, &gs, 2000).await).await;
    assert_eq!(standing(&w).await, None, "with an agent key named");
}

/// The refs a fresh grant by the node must name carry the OWNER's withdrawal
/// of the node's grant (the owner is a party to it), so the grant that
/// follows has the withdrawal in its causal past; a stranger's withdrawal
/// is named by nobody.
async fn refs_see_the_owners_withdrawal(dsn: &str) {
    let w = world(dsn).await;
    let gs = grant(&w, &w.k, 1000, None).await;
    put(&w.k.engine, &gs).await;
    let wd = put(&w.k.engine, &withdraw(&w.w, &gs, 2000).await).await;
    let refs =
        w.k.engine
            .community_trust_refs(&w.k.pen.iss, &w.k.pen.iss)
            .await
            .expect("the node's refs");
    assert!(
        refs.prev == Some(wd) || refs.cites.contains(&wd),
        "the node's refs name the owner's withdrawal of its grant: {refs:?}"
    );
    let g2 = put(
        &w.k.engine,
        &grant_with(&w, &w.k, 3000, None, true, None).await,
    )
    .await;
    assert_eq!(
        standing(&w).await,
        Some(g2.hex()),
        "the node's fresh grant, built by the refs, follows the owner's withdrawal"
    );
}

/// Prints, per case, what the read answers after a withdrawal and a fresh
/// grant; fails on purpose so the lines show in the log.
async fn show_who_may_regrant(dsn: &str) {
    let mut out = Vec::new();
    // (withdrawn by, regranted by)
    for (label, withdrawer, regranter) in [
        ("A: the node withdraws, the node regrants", 'k', 'k'),
        ("B: the owner withdraws, the node regrants", 'w', 'k'),
        ("C: the owner withdraws, the owner regrants", 'w', 'w'),
        ("D: the node withdraws, the owner regrants", 'k', 'w'),
    ] {
        let w = world(dsn).await;
        let gs = grant(&w, &w.k, 1000, None).await;
        let g1 = put(&w.k.engine, &gs).await;
        let by = if withdrawer == 'k' { &w.k } else { &w.w };
        let wd = put(&w.k.engine, &withdraw(by, &gs, 2000).await).await;
        let after_wd = standing(&w).await;
        let re = if regranter == 'k' { &w.k } else { &w.w };
        let refs =
            w.k.engine
                .community_trust_refs(&re.pen.iss, &w.k.pen.iss)
                .await
                .expect("refs");
        let g2 = put(
            &w.k.engine,
            &grant_with(&w, re, 3000, None, true, None).await,
        )
        .await;
        let dir = w.k.engine.federation_directory();
        let read =
            ciris_persist::ask::consent::community_trust_consent(dir.as_ref(), &w.k.pen.iss, None)
                .await;
        out.push(format!(
            "{label}: grant {} withdrawal {} regrant {}; after the withdrawal: {after_wd:?}; \
             the regrant's refs prev={:?} cites={:?}; after the regrant: standing {:?}; read {read:?}",
            g1.hex(),
            wd.hex(),
            g2.hex(),
            refs.prev.map(|p| p.hex()),
            refs.cites.iter().map(|c| c.hex()).collect::<Vec<_>>(),
            standing(&w).await,
        ));
    }
    panic!("WHO MAY REGRANT\n{}", out.join("\n"));
}

/// Longer sequences, printed: (`g` grant, `w` withdraw the party's latest
/// grant) by `k` (the node) or `o` (the owner). Fails on purpose.
async fn show_sequences(dsn: &str) {
    let mut out = Vec::new();
    let cases: [(&str, &str); 6] = [
        ("E1: node g, owner w, owner g, node g", "kg ow og kg"),
        ("E2: node g, owner w, node g, owner g", "kg ow kg og"),
        ("F: owner g, owner w, owner g (no node grant)", "og ow og"),
        ("F2: owner g, owner w, owner g, node g", "og ow og kg"),
        ("C: node g, owner w, owner g", "kg ow og"),
        ("G: node g, owner g, owner w, owner g", "kg og ow og"),
    ];
    for (label, steps) in cases {
        let w = world(dsn).await;
        let mut at = 1000u64;
        let mut last: std::collections::BTreeMap<char, Vec<u8>> = Default::default();
        let mut log = Vec::new();
        for st in steps.split(' ') {
            let (who, what) = (st.chars().next().unwrap(), st.chars().nth(1).unwrap());
            let by = if who == 'k' { &w.k } else { &w.w };
            at += 1000;
            if what == 'g' {
                let stm = grant_with(&w, by, at, None, true, None).await;
                let id = put(&w.k.engine, &stm).await;
                last.insert(who, stm);
                log.push(format!("{st}={}", &id.hex()[..8]));
            } else {
                // the owner withdraws the newest grant there is (its own, or
                // the node's when it has none)
                let target = last.get(&who).or_else(|| last.values().next()).cloned();
                let Some(target) = target else { continue };
                let id = put(&w.k.engine, &withdraw(by, &target, at).await).await;
                log.push(format!("{st}={}", &id.hex()[..8]));
            }
        }
        let dir = w.k.engine.federation_directory();
        let read =
            ciris_persist::ask::consent::community_trust_consent(dir.as_ref(), &w.k.pen.iss, None)
                .await;
        out.push(format!(
            "{label}: {}; standing {:?}; read {read:?}",
            log.join(" "),
            standing(&w).await
        ));
    }
    panic!("SEQUENCES\n{}", out.join("\n"));
}

/// A fresh grant built with the substrate's refs names the withdrawal it
/// follows, with no row id threaded by the caller.
async fn fresh_grant_by_refs(dsn: &str) {
    let w = world(dsn).await;
    let gs = grant(&w, &w.k, 1000, None).await;
    put(&w.k.engine, &gs).await;
    put(&w.k.engine, &withdraw(&w.k, &gs, 2000).await).await;
    assert_eq!(standing(&w).await, None);
    let g2 = put(
        &w.k.engine,
        &grant_with(&w, &w.k, 3000, None, true, None).await,
    )
    .await;
    assert_eq!(
        standing(&w).await,
        Some(g2.hex()),
        "the fresh grant by refs"
    );
    // The owner's fresh grant does not lift the NODE's own standing
    // withdrawal (the Kernel's joint rule: any party's standing revoke wins);
    // the node regrants to lift it.
    let w = world(dsn).await;
    let gs = grant(&w, &w.k, 1000, None).await;
    put(&w.k.engine, &gs).await;
    put(&w.k.engine, &withdraw(&w.k, &gs, 2000).await).await;
    let g2 = put(
        &w.k.engine,
        &grant_with(&w, &w.w, 3000, None, true, None).await,
    )
    .await;
    assert_eq!(standing(&w).await, None, "the node's withdrawal stands");
    let g3 = put(
        &w.k.engine,
        &grant_with(&w, &w.k, 4000, None, true, None).await,
    )
    .await;
    // Two parties' grants now stand (the owner's g2 and the node's g3): the
    // read names both, and the door answers with the smallest id of them.
    let dir = w.k.engine.federation_directory();
    let read =
        ciris_persist::ask::consent::community_trust_consent(dir.as_ref(), &w.k.pen.iss, None)
            .await
            .expect("read");
    let mut both = vec![g2, g3];
    both.sort();
    assert_eq!(
        read.basis, both,
        "the node regrants; both parties' grants stand"
    );
    assert_eq!(standing(&w).await, Some(both[0].hex()));
}

fn big<F, Fut>(f: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(64 << 20)
                .build()
                .expect("runtime")
                .block_on(f());
        })
        .expect("thread")
        .join()
        .expect("the test body");
}

/// SUBJECTS (CC 3.3.1): a grant counts only where `subject_key_ids` names
/// the node AND its owner; `consent_row` states none, so its grant is not
/// counted, however it was admitted. The agent key is optional.
async fn subjects_must_name_node_and_owner(dsn: &str) {
    let w = world(dsn).await;
    let st = ConsentStatement {
        dimension: DIM,
        subject: &w.k.pen.iss,
        consent_scope: None,
        for_key: None,
        body: None,
        scope: ClaimScope::SelfCollective,
        valid_until_ms: None,
        replaces: None,
        head: None,
        voice: None,
        prev: None,
        cites: &[],
        asserted_at_ms: 1000,
    };
    let plain = ciris_persist::ask::produce::consent_row(&w.k.pen, &st).expect("plain row");
    let plain = w.k.engine.sign_draft(&plain).await.expect("sign");
    put(&w.k.engine, &plain).await;
    assert_eq!(standing(&w).await, None, "no subject_key_ids: not counted");
    // The node alone is not enough either: the owner must be named.
    let only_node =
        ciris_persist::ask::produce::community_trust_grant(&w.k.pen, &st, &w.x.pen.iss, None)
            .expect("row naming a stranger as the owner");
    let only_node = w.k.engine.sign_draft(&only_node).await.expect("sign");
    put(&w.k.engine, &only_node).await;
    assert_eq!(
        standing(&w).await,
        None,
        "a row that does not name this node's owner is not counted"
    );
    let good = put(&w.k.engine, &grant(&w, &w.k, 3000, None).await).await;
    assert_eq!(standing(&w).await, Some(good.hex()), "node and owner named");
    let w2 = world(dsn).await;
    let with_agent = put(
        &w2.k.engine,
        &grant_with(&w2, &w2.k, 1000, None, false, Some(&w2.x.pen.iss)).await,
    )
    .await;
    assert_eq!(
        standing(&w2).await,
        Some(with_agent.hex()),
        "the agent key is optional, and welcome"
    );
}

macro_rules! both {
    ($name:ident, $body:ident) => {
        mod $name {
            use super::*;
            #[test]
            fn sqlite() {
                big(|| $body("sqlite::memory:"));
            }
            #[cfg(feature = "postgres")]
            #[test]
            fn postgres() {
                big(|| async {
                    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                        return;
                    };
                    $body(&dsn).await;
                    fresh_pg::drop_pg(&base, &name).await;
                });
            }
        }
    };
}

both!(none_and_node_grant, none_then_node_grant);
both!(owner_grants, owner_grant);
both!(withdrawn, grant_then_withdrawal);
both!(fresh_grant, fresh_grant_after_withdrawal);
both!(stranger, stranger_grant_is_not_counted);
both!(causal_past, causal_past_not_signed_instant);
both!(owner_withdraws, owner_withdraws_node_grant);
both!(fresh_by_refs, fresh_grant_by_refs);
both!(subjects, subjects_must_name_node_and_owner);
both!(refs_owner_withdrawal, refs_see_the_owners_withdrawal);

#[test]
fn zz_show_sequences() {
    big(|| show_sequences("sqlite::memory:"));
}

#[test]
fn zz_show_who_may_regrant() {
    big(|| show_who_may_regrant("sqlite::memory:"));
}
