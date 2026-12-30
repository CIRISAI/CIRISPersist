//! The erasure of one agent's traces where a store holds more than twenty
//! thousand traces of several agents (CIRISPersist#1389, step 2): on SQLite and
//! on the new store the same bodies go and the same stay.
//!
//! `BESIDE_TRACES` says how many (20,100 unless said).
#![cfg(all(feature = "ceg", feature = "scrub", feature = "test-anchor"))]

#[path = "beside/traces.rs"]
mod traces;

use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::BlobStorage as _;
use ciris_persist::scrub::NullScrubber;
use ciris_persist::{BackendDispatch, Engine};

/// The agents by their hash; the traces of the second are erased.
const AGENTS: [&str; 3] = ["agent-a", "agent-b", "agent-c"];
/// In one batch.
const TOGETHER: usize = 100;

async fn has(e: &Engine, sha: &[u8; 32]) -> bool {
    let has = match e.backend() {
        BackendDispatch::Sqlite(b) => b.has_blob(sha).await,
        BackendDispatch::Ceg(b) => b.has_blob(sha).await,
    };
    has.expect("a read")
}

/// How many bodies and how many statements each agent has.
async fn left(e: &Engine, all: &[(usize, RowId, [u8; 32])]) -> [(usize, usize); 3] {
    let mut out = [(0, 0); 3];
    let dir = e.federation_directory();
    for (agent, row, sha) in all {
        out[*agent].0 += usize::from(has(e, sha).await);
        let held = dir.edition2_voices(row).await.expect("a read");
        out[*agent].1 += usize::from(!held.is_empty());
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "minutes: more than twenty thousand traces"]
async fn the_traces_of_one_agent_go_from_among_twenty_thousand() {
    let n: usize = std::env::var("BESIDE_TRACES").map_or(20_100, |n| n.parse().expect("a number"));
    let home = tempfile::tempdir().expect("a folder");
    let (signer, at) = (traces::signer(), home.path().display());
    let mut stores = Vec::new();
    for address in [format!("sqlite:///{at}/a.db"), format!("ceg://{at}/store")] {
        let e = traces::engine(&signer, &address).await;
        stores.push(e);
    }
    let (mut all, since) = (Vec::with_capacity(n), std::time::Instant::now());
    for from in (0..n).step_by(TOGETHER) {
        let some: Vec<(String, &str, i64)> = (from..n.min(from + TOGETHER))
            .map(|i| {
                let at = 1_500_000 + i64::try_from(i).expect("small");
                (format!("t-{i}"), AGENTS[i % 3], at)
            })
            .collect();
        let (batch, rows) = traces::batch(&signer, &some).await;
        for (i, t) in rows.into_iter().enumerate() {
            all.push(((from + i) % 3, t.row, t.body));
        }
        for e in &stores {
            let got = e.receive_and_persist(batch.as_bytes(), &NullScrubber);
            got.await.expect("the batch is taken");
        }
        if from % 2_000 == 0 {
            println!("{from} traces, {:.0} s", since.elapsed().as_secs_f64());
        }
    }
    let of = |agent: usize| all.iter().filter(|t| t.0 == agent).count();
    let whole = [0, 1, 2].map(|a| (of(a), of(a)));
    let mut said = Vec::new();
    for e in &stores {
        assert_eq!(left(e, &all).await, whole, "all are there before");
        let mut answers = Vec::new();
        for _ in 0..2 {
            let t = std::time::Instant::now();
            let erased = e.delete_traces_for_agent_id_hash(AGENTS[1]).await;
            let erased = erased.expect("the erasure");
            println!("{erased:?} in {:.1} s", t.elapsed().as_secs_f64());
            answers.push((
                erased.trace_events,
                erased.trace_llm_calls,
                erased.detection_events_tombstoned,
            ));
        }
        said.push((answers, left(e, &all).await));
    }
    println!("SQLite {:?}\nthe new store {:?}", said[0], said[1]);
    // Every body of the one agent is gone, and none of the others'.
    let expected = [whole[0], (0, whole[1].1), whole[2]];
    assert_eq!(said[0].1, expected, "SQLite");
    assert_eq!(said[1].1, expected, "the new store");
    // The rows of a trace's events are tables of SQLite; the new store keeps none.
    let events = u64::try_from(whole[1].0).expect("small");
    assert_eq!(said[0].0, [(events, 0, 0), (0, 0, 0)]);
    assert_eq!(said[1].0, [(0, 0, 0); 2]);
}
