//! v62 successor of the pre-kernel `owner_of` bench (`kernel_paths`,
//! `BENCHMARKS-pre-kernel.md` §2; persist v61.4.1).
//!
//! `admission::owner_of(directory, node)` still exists in v62 but is a stub
//! that answers `Unsupported` ("re-sourced on ask::*"). The question it
//! answered, "who is this node's one owner", is now
//! `ask::accord_root::owner_of(dir, node)`, the seat lane's owner reading
//! over the node's held ownership rows (CC 3.2). This bench times that call.
//!
//! Same group (`owner_of`) and same ids as the pre-kernel bench, where the
//! probe is the same: `one_owner/{N}` (a node whose owner bound it, both
//! voices), `no_owner/{N}` (a node with a key record and no binding). `N` is
//! the number of background owner bindings in the store: 64 owners, each
//! binding its own node. The pre-kernel bench swept 1k / 16k / 64k and was
//! flat; here 16k and 64k persons are too slow to build (every node is an
//! engine with a signer, to voice its binding), so this sweeps 1k and 4k.
//! The `withdrawn` and `cosigned` probes have no counterpart: a v62 binding
//! is counted only with the node's voice, so `cosigned` is `one_owner`, and
//! withdrawing is a row the fixture here does not build.
//!
//! What differs from the v61 fixture: bindings are edition-2 `ownership:*`
//! rows landed with the owner's and the node's composite voices through
//! `put_edition2_statement`. A delta against the v61.4.1 numbers is the
//! call's, and the path's, together; this is not the same function.

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::accord_root::owner_of;
use ciris_persist::ask::produce::{further_voice, owner_binding, BindingScope, Pen};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::federation::FederationDirectory;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use criterion::{black_box, BenchmarkId, Criterion, SamplingMode};
use ed25519_dalek::SigningKey;
use std::sync::Arc;

const SIZES: [usize; 2] = [1_000, 4_000];
const OWNERS: usize = 64;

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
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "owner-bench").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("owner-bench-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("owner-bench".into()),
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

async fn put(e: &Engine, st: &[u8]) {
    e.put_edition2_statement(st, None).await.expect("kept");
}

/// `owner` binds `node` at federation scope; both voices land on `store`.
async fn bind(store: &Engine, owner: &Person, node: &Person, at_ms: u64) {
    let bd = owner_binding(
        &owner.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        at_ms,
    )
    .expect("binding");
    let o = owner.engine.sign_draft(&bd).await.expect("sign");
    let n = node
        .engine
        .sign_draft(&further_voice(&o, &node.pen).expect("voice"))
        .await
        .expect("sign");
    put(store, &o).await;
    put(store, &n).await;
}

struct Store {
    store: Engine,
    dir: Arc<dyn FederationDirectory>,
    one_owner: String,
    no_owner: String,
}

/// `n` background bindings by 64 owners, each of its own node, plus the two
/// probe nodes. The nodes' engines are dropped once they have voiced.
async fn build(n: usize) -> Store {
    let mut owners = Vec::with_capacity(OWNERS);
    for _ in 0..OWNERS {
        owners.push(person("user").await);
    }
    let store_node = person("node").await;
    let store = store_node.engine.clone();
    put(&store, &store_node.record).await;
    for o in &owners {
        put(&store, &o.record).await;
    }
    let probe = person("node").await;
    let lone = person("node").await;
    put(&store, &probe.record).await;
    put(&store, &lone.record).await;
    bind(&store, &owners[0], &probe, 500).await;
    for i in 0..n {
        let node = person("node").await;
        put(&store, &node.record).await;
        bind(&store, &owners[i % OWNERS], &node, 1_000 + i as u64).await;
    }
    let dir = store.federation_directory();
    Store {
        store,
        dir,
        one_owner: probe.pen.iss.clone(),
        no_owner: lone.pen.iss.clone(),
    }
}

fn owner_bench(c: &mut Criterion, rt: &tokio::runtime::Runtime) {
    let mut group = c.benchmark_group("owner_of");
    group.sample_size(30);
    group.sampling_mode(SamplingMode::Flat);
    for &n in &SIZES {
        let s = rt.block_on(build(n));
        let _keep = &s.store;
        for (name, node) in [("one_owner", &s.one_owner), ("no_owner", &s.no_owner)] {
            let got = rt
                .block_on(owner_of(
                    &*s.dir,
                    node,
                    ciris_persist::ask::seats::Reader::Everyone,
                ))
                .expect("owner reading")
                .owner;
            assert_eq!(got.is_some(), name == "one_owner", "{name}: {got:?}");
            group.bench_with_input(BenchmarkId::new(name, n), &n, |b, _| {
                b.iter(|| {
                    rt.block_on(async {
                        black_box(
                            owner_of(&*s.dir, node, ciris_persist::ask::seats::Reader::Everyone)
                                .await
                                .expect("owner reading"),
                        );
                    })
                });
            });
        }
    }
    group.finish();
}

fn main() {
    // ML-DSA-65 verification overflows a 2 MB stack.
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(|| {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(64 << 20)
                .build()
                .expect("runtime");
            let mut c = Criterion::default().configure_from_args();
            owner_bench(&mut c, &rt);
            c.final_summary();
        })
        .expect("thread")
        .join()
        .expect("the bench body");
}
