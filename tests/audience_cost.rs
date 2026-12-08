//! v62.3.1 — what the audience read COSTS per row (canonical-1: server 0.6.4 on
//! persist 62.3.0 went from ~14% of 4 cores to all 4, with Edge's replication
//! unchanged: about 1,600 class-0 `may_receive` asks per peer per minute).
//!
//! The rows are the ones the canonical serves most: rows at `self`. P owns two
//! nodes, NB and ND; 64 owner bindings of NB at `self` (P's and NB's voices)
//! are asked for ND (a node of P's self: `Yes`, CIRISServer#942) and for NC,
//! another person's node (`No`). The cost is counted in directory calls
//! (`FaultInjectingDirectory::calls`), not timed: the calls of 64 rows less
//! those of 16, over 48, is what one more row costs; the first row's cost is
//! one row's calls less those of an empty call (the context's own load). Over one
//! `AudienceContext` the peer's owner, person, keys and nodes are read once,
//! so one more row must cost less than half of what the FIRST row costs (the
//! first row pays for the peer's standing). On 62.3.0 every row re-read the
//! standing and walked the owner of every key in the row's audience.
//!
//! The witness uses only APIs that 62.1.1 has too, and prints its counts
//! before it asserts, so the same file measures the earlier releases.

// The directory double is built for tests and `test-anchor` only.
#![cfg(all(feature = "sqlite", feature = "test-anchor"))]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::audience::{may_receive_many, MayReceive};
use ciris_persist::ask::produce::{further_voice, owner_binding, BindingScope, Pen};
use ciris_persist::federation::directory_double::FaultInjectingDirectory;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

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
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "aud-cost").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("aud-cost-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("aud-cost".into()),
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

/// `owner` binds `node` at `scope` (the node voices it too); the row's id.
async fn bind(
    store: &Engine,
    owner: &Person,
    node: &Person,
    scope: &BindingScope<'_>,
    at_ms: u64,
) -> RowId {
    let bd = owner_binding(
        &owner.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        scope,
        at_ms,
    )
    .expect("binding");
    let o = owner.engine.sign_draft(&bd).await.expect("sign");
    let n = node
        .engine
        .sign_draft(&further_voice(&o, &node.pen).expect("voice"))
        .await
        .expect("sign");
    let id = put(store, &o).await;
    put(store, &n).await;
    id
}

const ROWS: usize = 64;
const FEW: usize = 16;

async fn one_more_row_costs_less_than_the_peer(dsn: &str) {
    let p = person(dsn, "user").await;
    let nb = person(dsn, "node").await;
    let nd = person(dsn, "node").await;
    let c = person(dsn, "user").await;
    let nc = person(dsn, "node").await;
    let store = nb.engine.clone();
    for x in [&p, &nb, &nd, &c, &nc] {
        put(&store, &x.record).await;
    }
    bind(&store, &p, &nb, &BindingScope::Federation, 500).await;
    bind(&store, &p, &nd, &BindingScope::Federation, 501).await;
    bind(&store, &c, &nc, &BindingScope::Federation, 502).await;
    let mut rows = Vec::with_capacity(ROWS);
    for i in 0..ROWS {
        rows.push(bind(&store, &p, &nb, &BindingScope::SelfScope, 1_000 + i as u64).await);
    }
    let dir = FaultInjectingDirectory::new(store.federation_directory());
    let mut costs = Vec::new();
    for (who, peer) in [("P's other node", &nd), ("a stranger's node", &nc)] {
        let cost = |n: usize| {
            let (dir, rows) = (&dir, &rows);
            async move {
                let before = dir.calls();
                let out = may_receive_many(dir, &rows[..n], &peer.pen.iss)
                    .await
                    .expect("read");
                (dir.calls() - before, out)
            }
        };
        // Each call loads its own context: an empty call is that load alone.
        let (load, _) = cost(0).await;
        let first = cost(1).await.0 - load;
        let (few, _) = cost(FEW).await;
        let (all, answers) = cost(ROWS).await;
        let per_row = (all - few) / (ROWS - FEW);
        let yes = answers
            .iter()
            .filter(|(_, m)| matches!(m, MayReceive::Yes))
            .count();
        println!(
            "AUDIENCE COST {who}: context {load} calls, first row {first}, {FEW} rows {few}, \
             {ROWS} rows {all}, one more row {per_row}; {yes} of {ROWS} Yes"
        );
        costs.push((who, first, per_row, yes));
    }
    for (who, first, per_row, _) in &costs {
        assert!(
            per_row * 2 < *first,
            "{who}: one more row costs {per_row} directory calls, the first row {first}: \
             the peer's standing is read per row"
        );
    }
    assert_eq!(costs[0].3, ROWS, "a node of P's self is served every row");
    assert_eq!(costs[1].3, 0, "a stranger's node is served none");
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

mod per_row_cost {
    use super::*;
    #[test]
    fn sqlite() {
        big(|| one_more_row_costs_less_than_the_peer("sqlite::memory:"));
    }
    #[cfg(feature = "postgres")]
    #[test]
    fn postgres() {
        big(|| async {
            let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            one_more_row_costs_less_than_the_peer(&dsn).await;
            fresh_pg::drop_pg(&base, &name).await;
        });
    }
}
