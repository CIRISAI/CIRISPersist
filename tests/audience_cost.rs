//! v62.3.1 — what the audience read COSTS per row (canonical-1: server 0.6.4 on
//! persist 62.3.0 went from ~14% of 4 cores to all 4, with Edge's replication
//! unchanged: about 1,600 class-0 `may_receive` asks per peer per minute).
//!
//! The rows are the ones the canonical serves most: rows at `self`. P owns two
//! nodes, NB and ND; 64 owner bindings of NB at `self` (P's and NB's voices)
//! are asked for ND and for NC, another person's node. A binding at `self` is
//! its bound node's self (the Kernel's copy route), so ND and NC are each
//! `No` for every one of them. The cost is counted in directory calls
//! (`FaultInjectingDirectory::calls`), not timed: the calls of 64 rows less
//! those of 16, over 48, is what one more row costs; the first row's cost is
//! one row's calls less those of an empty call (the context's own load). The
//! keys the route reads for a row (a node's live owner, the person a key
//! speaks for, a person's live keys, whether a named row is held) are read
//! once per context, so one more row costs at most `PER_ROW_CALLS` calls.
//!
//! The whole-store scan is built once per store change, whoever asks
//! (`shared_until_the_store_changes`). The directory call counts are still
//! printed.

// The directory double is built for tests and `test-anchor` only.
#![cfg(all(feature = "sqlite", feature = "test-anchor"))]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::audience::{may_receive_many, owned_nodes, MayReceive};
use ciris_persist::ask::counters;
use ciris_persist::ask::produce::{
    further_voice, occurrence, owner_binding, BindingScope, Occurrence, OccurrenceKind, Pen,
};
use ciris_persist::ask::rows::Scan;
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

/// P adds the device `dev` at `self` (P's occurrence and the device's voice):
/// a row P signs at its own self. The row's id.
async fn self_device_add(store: &Engine, p: &Person, dev: &Person, at_ms: u64) -> RowId {
    let head = RowId::of_statement(&p.record).expect("head");
    let occ = occurrence(
        &p.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &dev.pen.iss,
            device_class: "phone",
            asserted_at_ms: at_ms,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head.0,
            further_heads: &[],
            cites: &[],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("occurrence draft");
    let by_p = p.engine.sign_draft(&occ).await.expect("person signs");
    let by_d = dev
        .engine
        .sign_draft(&further_voice(&by_p, &dev.pen).expect("voice"))
        .await
        .expect("device signs");
    let id = put(store, &by_p).await;
    put(store, &by_d).await;
    id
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

/// The most directory calls one more row of the audience read costs.
const PER_ROW_CALLS: usize = 8;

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
        let standings_before = counters().standings_read;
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
        costs.push((
            who,
            first,
            per_row,
            yes,
            counters().standings_read - standings_before,
        ));
    }
    for (who, first, per_row, _, standings) in &costs {
        assert_eq!(
            *standings, 0,
            "{who}: a row the route places reads no peer standing"
        );
        assert!(
            per_row <= first,
            "{who}: one more row costs {per_row} directory calls, the first row {first}"
        );
        assert!(
            *per_row <= PER_ROW_CALLS,
            "{who}: one more row costs {per_row} directory calls, at most {PER_ROW_CALLS}"
        );
    }
    assert_eq!(
        costs[0].3, 0,
        "a binding at self is its node's self: P's other node is served none"
    );
    assert_eq!(costs[1].3, 0, "a stranger's node is served none");
    shared_until_the_store_changes(dsn, &store, &dir, &p, &rows).await;
}

/// v62.5.0 — the scan and the context are shared until the store changes,
/// and not past it. A write and four reads at once after it build at most
/// one scan per generation met (the write's own admission may be the one
/// that builds it), ONE context and ONE standing. Then a
/// node NE that P does not own is refused P's rows at `self`; P binds NE (a
/// write), and the next read serves it: nothing kept from before the write
/// answered.
async fn shared_until_the_store_changes(
    dsn: &str,
    store: &Engine,
    dir: &FaultInjectingDirectory,
    p: &Person,
    rows: &[RowId],
) {
    let ne = person(dsn, "node").await;
    let who = ne.pen.iss.clone();
    // Rows P signs at its own self: a node P owns is served them.
    let dev = person(dsn, "user").await;
    put(store, &dev.record).await;
    let mut occs = Vec::new();
    for i in 0..4u64 {
        occs.push(self_device_add(store, p, &dev, 7_000 + i).await);
    }
    // v62.7.0 (CIRISPersist#1330) — the audience and the seat lane build no
    // whole-store scan: they read the store's indexes. One is asked for here,
    // so that the change below has a kept scan to advance (what this witness
    // is about: a scan some other caller holds is advanced, not re-read).
    Scan::shared(dir).await.expect("a base scan");
    let before = counters();
    put(store, &ne.record).await;
    let written = counters();
    let ask = || may_receive_many(dir, &rows[..4], &who);
    let (a, b, c, d) = tokio::join!(ask(), ask(), ask(), ask());
    let after = counters();
    println!(
        "SHARED one write, then four reads at once: generations seen {}, scans built {}, shared \
         {}, contexts built {}, shared {}, standings {}, seat gathers {}",
        after.generations_seen - before.generations_seen,
        after.scans_built - before.scans_built,
        after.scans_shared - before.scans_shared,
        after.contexts_built - before.contexts_built,
        after.contexts_shared - before.contexts_shared,
        after.standings_read - before.standings_read,
        after.seat_gathers - before.seat_gathers,
    );
    assert!(
        after.scans_built - before.scans_built <= after.generations_seen - before.generations_seen,
        "at most one scan is built per store generation met"
    );
    assert!(
        after.scans_built - written.scans_built <= 1,
        "four reads at once after one write build at most one scan between them"
    );
    assert_eq!(
        (
            after.contexts_built - written.contexts_built,
            after.standings_read - written.standings_read
        ),
        (1, 0),
        "four reads at once after one write build one context and read no standing"
    );
    for out in [a, b, c, d] {
        let out = out.expect("read");
        assert!(
            out.iter().all(|(_, m)| matches!(m, MayReceive::No)),
            "a node P does not own is served no row at P's self"
        );
    }
    let quiet = counters();
    may_receive_many(dir, rows, &who).await.expect("read");
    let still = counters();
    assert_eq!(
        (
            still.scans_built - quiet.scans_built,
            still.contexts_built - quiet.contexts_built,
            still.standings_read - quiet.standings_read
        ),
        (0, 0, 0),
        "with no write, 64 more rows build no scan, no context and no standing"
    );
    let unowned = may_receive_many(dir, &occs, &who).await.expect("read");
    assert!(
        unowned.iter().all(|(_, m)| matches!(m, MayReceive::No)),
        "a node P does not own is served no row P signs at its self"
    );
    bind(store, p, &ne, &BindingScope::Federation, 9_000).await;
    let now = may_receive_many(dir, &occs, &who).await.expect("read");
    let yes = now
        .iter()
        .filter(|(_, m)| matches!(m, MayReceive::Yes))
        .count();
    assert_eq!(
        yes,
        occs.len(),
        "once P binds the node, the next read serves it: nothing from before the write answers"
    );
    let bound = may_receive_many(dir, rows, &who).await.expect("read");
    assert!(
        bound.iter().all(|(_, m)| matches!(m, MayReceive::No)),
        "a binding at self stays its bound node's self"
    );
    // v62.5.3 — a seat reading asked OUTSIDE a read door runs over the kept
    // state too: asked again with no write, it reads no row.
    let person = p.pen.iss.clone();
    let first = owned_nodes(dir, &person).await.expect("owned nodes");
    let warm = counters();
    let again = owned_nodes(dir, &person).await.expect("owned nodes");
    let cold = counters();
    println!(
        "OWNED NODES asked again with no write: rows read {}, shared {}, seat gathers {}",
        cold.rows_read - warm.rows_read,
        cold.rows_shared - warm.rows_shared,
        cold.seat_gathers - warm.seat_gathers,
    );
    assert_eq!(first, again);
    assert!(first.len() >= 3, "P owns NB, ND and NE: {}", first.len());
    assert_eq!(
        cold.rows_read - warm.rows_read,
        0,
        "a seat reading asked again with no write reads no row from the directory"
    );
    assert!(
        cold.rows_shared > warm.rows_shared,
        "it is answered from the kept rows"
    );
    // v62.5.1 — the shared scan was ADVANCED over the rows that changed, and
    // is the scan a whole read gives.
    let shared = Scan::shared(dir).await.expect("shared scan");
    let whole = Scan::of(dir).await.expect("whole scan");
    let end = counters();
    println!(
        "ADVANCE scans advanced {}, rows refolded {}, whole scans built {}",
        end.scans_advanced - before.scans_advanced,
        end.scan_rows_refolded - before.scan_rows_refolded,
        end.scans_built - before.scans_built,
    );
    assert_eq!(
        shared.rows, whole.rows,
        "an advanced scan is the whole read"
    );
    assert!(
        end.scans_advanced > before.scans_advanced,
        "a store change advances the kept scan"
    );
    // The two whole scans here are this function's own `Scan::of` and at
    // most one more; the writes above built none.
    assert!(
        end.scans_built - before.scans_built <= 2,
        "the writes rebuilt no whole scan: {}",
        end.scans_built - before.scans_built
    );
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

/// One test over both backends in turn: the counters are the process's.
#[test]
fn per_row_cost_both_backends() {
    big(|| async {
        one_more_row_costs_less_than_the_peer("sqlite::memory:").await;
        #[cfg(feature = "postgres")]
        {
            let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                eprintln!("postgres skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            one_more_row_costs_less_than_the_peer(&dsn).await;
            fresh_pg::drop_pg(&base, &name).await;
        }
    });
}
