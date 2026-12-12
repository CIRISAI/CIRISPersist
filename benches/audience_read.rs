//! v62 audience read, timed (the instrument `tests/audience_cost.rs` counts
//! with, as a clock).
//!
//! Canonical-1 went from about 14% of 4 cores on 62.3.0 to all 4 with Edge's
//! replication unchanged (about 1,600 class-0 `may_receive` asks per peer per
//! minute); 62.3.1, 62.5.0, 62.5.1 and 62.5.3 each took cost out of the path.
//! This bench times the same asks on the same fixture, so the tags can be run
//! against each other in one job (`bench.yml`, mode `ab`, `before_ref`).
//!
//! Fixture (the one `tests/audience_cost.rs` builds): person P owns two nodes,
//! NB and ND; person C owns NC. 64 owner bindings of NB at `self` (P's and
//! NB's voices) are asked for ND (a node of P's self: `Yes`) and for NC
//! (another person's node: `No`).
//!
//! Only API present from v62.3.0 on is used, so the SAME file builds on every
//! tag from there (it prints no counters: `ask::counters()` is 62.5.0+, and
//! `FaultInjectingDirectory::calls` is 62.3.1+ and `test-anchor` only).
//!
//! Ids:
//! - `audience_read/may_receive_many/{peer}/{n}`: one call over the first `n`
//!   of the rows, store unchanged between calls (the replication shape);
//! - `audience_read/owned_nodes/p`: P's owned nodes, store unchanged;
//! - `audience_read_write/store_change_then_64`: a new person's `key:record`
//!   is put (a store change), then 64 rows are asked. 62.5.0 shared one scan
//!   per generation and 62.5.1 advanced it instead of rebuilding it, which is
//!   what this id measures. The store grows by a handful of rows over the run
//!   (group config keeps it to a dozen or so iterations).

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::audience::{may_receive_many, owned_nodes, MayReceive};
use ciris_persist::ask::produce::{further_voice, owner_binding, BindingScope, Pen};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::federation::FederationDirectory;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use criterion::{black_box, BatchSize, BenchmarkId, Criterion, SamplingMode};
use ed25519_dalek::SigningKey;
use std::sync::Arc;
use std::time::Duration;

const ROWS: usize = 64;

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

async fn person(ty: &str) -> Person {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "aud-bench").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("aud-bench-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("aud-bench".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), "sqlite::memory:")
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

struct Fixture {
    store: Engine,
    dir: Arc<dyn FederationDirectory>,
    p: Person,
    nd: Person,
    nc: Person,
    rows: Vec<RowId>,
}

async fn fixture() -> Fixture {
    let p = person("user").await;
    let nb = person("node").await;
    let nd = person("node").await;
    let c = person("user").await;
    let nc = person("node").await;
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
    let dir = store.federation_directory();
    Fixture {
        store,
        dir,
        p,
        nd,
        nc,
        rows,
    }
}

fn audience_read(c: &mut Criterion, rt: &tokio::runtime::Runtime, fx: &Fixture) {
    let mut group = c.benchmark_group("audience_read");
    group.sample_size(30);
    group.sampling_mode(SamplingMode::Flat);
    for (peer_name, peer) in [("p_other_node", &fx.nd), ("stranger", &fx.nc)] {
        for n in [1usize, 16, ROWS] {
            // Asked once untimed: the first call after the fixture builds the
            // context, and the id is the steady-state ask.
            let answers = rt
                .block_on(may_receive_many(&*fx.dir, &fx.rows[..n], &peer.pen.iss))
                .expect("read");
            let yes = answers
                .iter()
                .filter(|(_, m)| matches!(m, MayReceive::Yes))
                .count();
            // The answers are what `tests/audience_cost.rs` asserts: a node of
            // P's self is served every row, a stranger's node none. A before
            // checkout that answered otherwise would be timing another path.
            let want = if peer_name == "stranger" { 0 } else { n };
            assert_eq!(yes, want, "{peer_name}: {yes} of {n} rows served");
            group.bench_with_input(
                BenchmarkId::new(format!("may_receive_many/{peer_name}"), n),
                &n,
                |b, &n| {
                    b.iter(|| {
                        rt.block_on(async {
                            let out = may_receive_many(&*fx.dir, &fx.rows[..n], &peer.pen.iss)
                                .await
                                .expect("read");
                            black_box(out);
                        })
                    });
                },
            );
        }
    }
    group.bench_function("owned_nodes/p", |b| {
        b.iter(|| {
            rt.block_on(async {
                black_box(owned_nodes(&*fx.dir, &fx.p.pen.iss).await.expect("owned"));
            })
        });
    });
    group.finish();
}

fn audience_read_write(c: &mut Criterion, rt: &tokio::runtime::Runtime, fx: &Fixture) {
    let mut group = c.benchmark_group("audience_read_write");
    // A handful of iterations: each one adds a person to the store, and the
    // ids are only comparable across tags if the store grows by about the
    // same few rows. Flat sampling with a ~1 ms budget runs one iteration a
    // sample (plus the warm-up's).
    group.sample_size(10);
    group.sampling_mode(SamplingMode::Flat);
    group.warm_up_time(Duration::from_millis(1));
    group.measurement_time(Duration::from_millis(10));
    group.bench_function("store_change_then_64", |b| {
        b.iter_batched(
            // Untimed: a new person, signed.
            || rt.block_on(person("node")),
            |newcomer| {
                rt.block_on(async {
                    put(&fx.store, &newcomer.record).await;
                    let out = may_receive_many(&*fx.dir, &fx.rows, &fx.nd.pen.iss)
                        .await
                        .expect("read");
                    black_box(out);
                })
            },
            BatchSize::PerIteration,
        );
    });
    group.finish();
}

fn main() {
    // ML-DSA-65 verification overflows a 2 MB stack (the tests run on a
    // 256 MB thread with 64 MB workers, `tests/audience_cost.rs::big`).
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(|| {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(64 << 20)
                .build()
                .expect("runtime");
            let fx = rt.block_on(fixture());
            let mut c = Criterion::default().configure_from_args();
            audience_read(&mut c, &rt, &fx);
            audience_read_write(&mut c, &rt, &fx);
            c.final_summary();
        })
        .expect("thread")
        .join()
        .expect("the bench body");
}
