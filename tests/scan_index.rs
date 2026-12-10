//! v62.6.0 — a lookup over the kept scan looks only at the rows it needs, and
//! answers what the walk over every row answered.
//!
//! Two stores hold the same small cluster (a chain of rows, a few key
//! records, a revocation) among 20 and then 400 unrelated rows. Each lookup
//! (`naming`, `descendants`, `over`, `of_family`, `key_lane`) must:
//! - answer what a reference walk over every row answers (the algorithm of
//!   62.5.3, kept here as the oracle), and
//! - look at the same number of rows in both stores, by the counter
//!   `scan_rows_visited`, not by a timing.
//!
//! One test: the counters are the process's.
#![cfg(feature = "sqlite")]

use ciris_persist::ask::counters;
use ciris_persist::ask::rows::{decode_statement, Object, Scan};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::FederationDirectory;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::{row_ref, sign_row_statement};
use ciris_verify_core::namespace_match::family_id;
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
use std::sync::Arc;

const IDENT: &str = "urn:ietf:params:oauth:ckt:sha-256:identity";

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn map(v: Vec<(&str, Value)>) -> Value {
    Value::Map(v.into_iter().map(|(k, v)| (t(k), v)).collect())
}

fn sign(seed: u8, sub: &str, family: &str, payload: &Value) -> Vec<u8> {
    let key =
        ciris_crypto::composite::CompositeSigningKey::from_seeds(&[seed ^ 0x55; 32], &[seed; 32]);
    sign_row_statement(&key, IDENT, sub, "scores", family, payload, vec![]).expect("sign")
}

async fn put(d: &dyn FederationDirectory, bytes: &[u8]) -> RowId {
    let a = decode_statement(bytes).expect("decode");
    d.put_edition2_statement(&a).await.expect("put");
    a.row_id
}

/// A row of `family` about `sub` that names `names` under the given roles.
async fn row(
    d: &dyn FederationDirectory,
    n: u64,
    family: &str,
    sub: &str,
    names: &[(&str, RowId)],
) -> RowId {
    let mut p = vec![("asserted_at", Value::Uint(1_000 + n))];
    let refs: Vec<(&str, Value)> = names.iter().map(|(r, id)| (*r, row_ref(&id.0))).collect();
    if !refs.is_empty() {
        p.push(("refs", map(refs)));
    }
    put(d, &sign(0x31, sub, family, &map(p))).await
}

/// The cluster, and `noise` rows that have nothing to do with it.
struct Cluster {
    root: RowId,
    chain: Vec<RowId>,
    records: Vec<RowId>,
}

async fn build(d: &dyn FederationDirectory, noise: u64) -> Cluster {
    let root = row(d, 0, "chat:general", "S-root", &[]).await;
    let c1 = row(d, 1, "chat:general", "S-c1", &[("prev", root)]).await;
    let c2 = row(d, 2, "chat:general", "S-c2", &[("prev", c1)]).await;
    let a = row(d, 3, "key:record", "KA", &[]).await;
    let b = row(d, 4, "key:record", "KB", &[("target", a)]).await;
    let c = row(d, 5, "key:record", "KC", &[]).await;
    let rev = row(d, 6, "key:revocation", "KA", &[]).await;
    for n in 0..noise {
        row(d, 100 + n, "chat:general", &format!("N-{n}"), &[]).await;
    }
    Cluster {
        root,
        chain: vec![root, c1, c2],
        records: vec![a, b, c, rev],
    }
}

/// The 62.5.3 walks over every row: the oracle.
fn walk_key_lane(scan: &Scan, keys: &[String]) -> BTreeSet<RowId> {
    let rec = family_id("key:record");
    let rev = family_id("key:revocation");
    let occ = family_id("identity:occurrence");
    let occ_rev = family_id("identity:occurrence_revocation");
    let mut ks: BTreeSet<String> = keys.iter().cloned().collect();
    let mut lane: BTreeSet<RowId> = BTreeSet::new();
    loop {
        let before = (ks.len(), lane.len());
        let named: BTreeSet<RowId> = lane
            .iter()
            .filter_map(|i| scan.rows.get(i))
            .filter(|r| r.family == rec)
            .flat_map(|r| r.targets.iter().copied())
            .collect();
        for (id, r) in &scan.rows {
            let hit = if r.family == rec {
                ks.contains(&r.sub)
                    || named.contains(id)
                    || r.targets.iter().any(|t| lane.contains(t))
            } else if r.family == rev {
                ks.contains(&r.sub)
            } else if r.family == occ || r.family == occ_rev {
                ks.contains(&r.sub)
                    || r.identity_key_id.as_ref().is_some_and(|k| ks.contains(k))
                    || r.occurrence_key_id.as_ref().is_some_and(|k| ks.contains(k))
            } else {
                false
            };
            if !hit {
                continue;
            }
            lane.insert(*id);
            if r.family == rec {
                ks.insert(r.sub.clone());
            } else if r.family == occ || r.family == occ_rev {
                ks.extend(r.identity_key_id.iter().cloned());
                ks.extend(r.occurrence_key_id.iter().cloned());
                ks.extend(r.keys.iter().cloned());
            }
        }
        if before == (ks.len(), lane.len()) {
            return lane;
        }
    }
}

fn walk_descendants(scan: &Scan, seeds: &BTreeSet<RowId>) -> BTreeSet<RowId> {
    let mut out: BTreeSet<RowId> = seeds
        .iter()
        .filter(|s| scan.rows.contains_key(s))
        .copied()
        .collect();
    loop {
        let before = out.len();
        for (id, r) in &scan.rows {
            if r.names.iter().any(|n| out.contains(n) || seeds.contains(n)) {
                out.insert(*id);
            }
        }
        if out.len() == before {
            return out;
        }
    }
}

/// Run every lookup; return the answers and the rows each looked at.
fn lookups(scan: &Scan, c: &Cluster) -> (Vec<BTreeSet<RowId>>, Vec<u64>) {
    let mut answers = Vec::new();
    let mut cost = Vec::new();
    let mut measure = |f: &dyn Fn() -> BTreeSet<RowId>| {
        let before = counters().scan_rows_visited;
        answers.push(f());
        cost.push(counters().scan_rows_visited - before);
    };
    measure(&|| scan.naming(&c.root));
    measure(&|| scan.descendants(&BTreeSet::from([c.root])));
    measure(&|| scan.over(&Object::Row(c.root)));
    measure(&|| scan.over(&Object::Key("KA".to_owned())));
    measure(&|| scan.of_family(&family_id("key:revocation")));
    measure(&|| scan.key_lane(&["KA".to_owned()]).expect("lane"));
    measure(&|| scan.key_lane(&["KC".to_owned()]).expect("lane"));
    measure(&|| scan.key_lane(&["nobody".to_owned()]).expect("lane"));
    (answers, cost)
}

/// The store, the cluster, and the rows the engine itself seeded before the
/// cluster was built (the genesis an engine boots with: CIRISPersist#1328).
async fn store(noise: u64) -> (tempfile::TempDir, Engine, Cluster, u64) {
    let home = tempfile::tempdir().expect("tempdir");
    let dsn = format!("sqlite:///{}", home.path().join("idx.db").display());
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x62; 32]),
        "scan-index".into(),
        None,
        None,
    ));
    let engine = Engine::with_signer(signer, &dsn).await.expect("engine");
    let seeded = u64::try_from(
        Scan::of(engine.federation_directory().as_ref())
            .await
            .expect("seeded scan")
            .rows
            .len(),
    )
    .expect("count");
    let cluster = build(engine.federation_directory().as_ref(), noise).await;
    (home, engine, cluster, seeded)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lookup_looks_at_what_it_needs_and_answers_as_the_walk_did() {
    let mut costs = Vec::new();
    for noise in [20u64, 400] {
        let (_home, engine, c, seeded) = store(noise).await;
        let dir = engine.federation_directory();
        let scan = Scan::shared(dir.as_ref()).await.expect("scan");
        assert_eq!(
            u64::try_from(scan.rows.len()).expect("count"),
            seeded + 7 + noise,
            "the cluster and the noise over what the engine seeded"
        );

        // The answers are the walk's.
        let (answers, cost) = lookups(&scan, &c);
        let seeds = BTreeSet::from([c.root]);
        assert_eq!(answers[1], walk_descendants(&scan, &seeds));
        assert_eq!(answers[1], c.chain.iter().copied().collect::<BTreeSet<_>>());
        assert_eq!(answers[0], BTreeSet::from([c.chain[1]]));
        assert_eq!(answers[2], answers[1]);
        assert_eq!(answers[4], BTreeSet::from([c.records[3]]));
        for (i, keys) in [["KA"], ["KC"], ["nobody"]].iter().enumerate() {
            let keys: Vec<String> = keys.iter().map(|k| (*k).to_owned()).collect();
            assert_eq!(answers[5 + i], walk_key_lane(&scan, &keys), "{keys:?}");
        }
        // KA's lane holds the record, the record that targets it, and the
        // revocation; KC's only its own record; nobody's nothing.
        assert_eq!(
            answers[5],
            BTreeSet::from([c.records[0], c.records[1], c.records[3]])
        );
        assert_eq!(answers[6], BTreeSet::from([c.records[2]]));
        assert!(answers[7].is_empty());

        // The indexes are exact after an advance: one new row, then a whole
        // read says the same, index and all.
        c_one_more(dir.as_ref(), noise).await;
        let advanced = Scan::shared(dir.as_ref()).await.expect("scan");
        let whole = Scan::of(dir.as_ref()).await.expect("whole");
        assert_eq!(*advanced, whole, "an advanced scan, indexes included");
        let (after, _) = lookups(&advanced, &c);
        assert_eq!(after[1], answers[1], "an unrelated row changes no answer");
        costs.push(cost);
    }
    println!("ROWS LOOKED AT at 20 and 400 noise rows: {costs:?}");
    assert_eq!(
        costs[0], costs[1],
        "a lookup looks at the same rows in a store twenty times the size"
    );
    assert!(costs[1].iter().all(|n| *n <= 12), "and few: {:?}", costs[1]);
}

/// One more unrelated row, so the next shared scan is an advance.
async fn c_one_more(d: &dyn FederationDirectory, noise: u64) {
    row(d, 9_000 + noise, "chat:general", "N-extra", &[]).await;
}
