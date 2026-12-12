//! v62.6.0 / v62.7.0 — a lookup reads only what it needs, and answers what
//! the walk over every row answered.
//!
//! Two stores hold the same small cluster (a chain of rows, a few key
//! records, a revocation) among 20 and then 400 unrelated rows. Each lookup
//! (`rows_naming`, `over_object`, `rows_by_family`, `key_lane_of`) must:
//! - answer what a reference walk over every row answers (the algorithm of
//!   62.5.3, kept here as the oracle), and
//! - cost the same in both stores: the rows it looks at (`scan_rows_visited`)
//!   and the directory reads it makes (`index_reads`), not a timing.
//!
//! v62.7.0 (CIRISPersist#1330): the lookups are the store's indexes, not the
//! kept scan; every selector and every head the store serves is also checked
//! against the scan's own answer (`Scan::select`, `Scan::head_of`) on the
//! cluster, on sqlite and, where `CIRIS_PERSIST_TEST_PG_URL` is set, on
//! postgres.
//!
//! One test: the counters are the process's.
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_persist::ask::counters;
use ciris_persist::ask::rows::{
    decode_statement, key_lane_of, over_object, rows_about, rows_by_family, rows_by_signer,
    rows_naming, signed_by_over, Object, Scan,
};
use ciris_persist::federation::edition2::index_reads::RowSelector;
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

/// The identity reference of the one key every row here is signed by.
fn signer_ref() -> String {
    let bytes = sign(
        0x31,
        "x",
        "chat:general",
        &map(vec![("asserted_at", Value::Uint(1))]),
    );
    ciris_verify_core::edition2::identity_ref(&decode_statement(&bytes).expect("decode").kid)
}

async fn put(d: &dyn FederationDirectory, bytes: &[u8]) -> RowId {
    let a = decode_statement(bytes).expect("decode");
    d.put_edition2_statement(&a).await.expect("put");
    a.row_id
}

/// A row of `family` about `sub` that names `names` under the given roles,
/// and states `extra` payload members.
async fn row_with(
    d: &dyn FederationDirectory,
    n: u64,
    family: &str,
    sub: &str,
    names: &[(&str, RowId)],
    extra: Vec<(&str, Value)>,
) -> RowId {
    let mut p = vec![("asserted_at", Value::Uint(1_000 + n))];
    let refs: Vec<(&str, Value)> = names.iter().map(|(r, id)| (*r, row_ref(&id.0))).collect();
    if !refs.is_empty() {
        p.push(("refs", map(refs)));
    }
    p.extend(extra);
    put(d, &sign(0x31, sub, family, &map(p))).await
}

async fn row(
    d: &dyn FederationDirectory,
    n: u64,
    family: &str,
    sub: &str,
    names: &[(&str, RowId)],
) -> RowId {
    row_with(d, n, family, sub, names, vec![]).await
}

/// The cluster, and `noise` rows that have nothing to do with it.
struct Cluster {
    root: RowId,
    chain: Vec<RowId>,
    records: Vec<RowId>,
    /// An occurrence row of key KO that names KI and KOCC in its payload.
    occurrence: RowId,
    /// An occurrence row naming the same keys, authored by another key.
    foreign: RowId,
    /// A row that names the record KC by its `attached_head_digest` alone.
    attached: RowId,
}

async fn build(d: &dyn FederationDirectory, noise: u64) -> Cluster {
    let root = row(d, 0, "chat:general", "S-root", &[]).await;
    let c1 = row(d, 1, "chat:general", "S-c1", &[("prev", root)]).await;
    let c2 = row(d, 2, "chat:general", "S-c2", &[("prev", c1)]).await;
    let a = row(d, 3, "key:record", "KA", &[]).await;
    let b = row(d, 4, "key:record", "KB", &[("target", a)]).await;
    let c = row(d, 5, "key:record", "KC", &[]).await;
    let rev = row(d, 6, "key:revocation", "KA", &[]).await;
    let occurrence = row_with(
        d,
        7,
        "identity:occurrence",
        "KO",
        &[],
        vec![
            ("author", t("KI")),
            ("identity_key_id", t("KI")),
            ("occurrence_key_id", t("KOCC")),
        ],
    )
    .await;
    // The same keys named by another key's row: no row of KI's roster.
    let foreign = row_with(
        d,
        10,
        "identity:occurrence",
        "KO",
        &[],
        vec![
            ("author", t("KX")),
            ("identity_key_id", t("KI")),
            ("occurrence_key_id", t("KOCC")),
        ],
    )
    .await;
    // The record KI that the occurrence row names: in KO's lane through it.
    row(d, 8, "key:record", "KI", &[]).await;
    let attached = row_with(
        d,
        9,
        "chat:general",
        "S-att",
        &[],
        vec![("attached_head_digest", Value::Bytes(c.0.to_vec()))],
    )
    .await;
    for n in 0..noise {
        row(d, 100 + n, "chat:general", &format!("N-{n}"), &[]).await;
    }
    Cluster {
        root,
        chain: vec![root, c1, c2],
        records: vec![a, b, c, rev],
        occurrence,
        foreign,
        attached,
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
            } else if (r.family == occ || r.family == occ_rev)
                && (r.family != occ
                    || (r.identity_key_id.is_some() && r.author == r.identity_key_id))
            {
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

/// Run every lookup through the directory; return the answers, and for each
/// the rows it looked at and the directory reads it made.
async fn lookups(
    d: &dyn FederationDirectory,
    c: &Cluster,
) -> (Vec<BTreeSet<RowId>>, Vec<(u64, u64)>) {
    let mut answers = Vec::new();
    let mut cost = Vec::new();
    macro_rules! measure {
        ($e:expr) => {{
            let (v0, r0) = (counters().scan_rows_visited, counters().index_reads);
            let got: BTreeSet<RowId> = $e.into_iter().collect();
            answers.push(got);
            cost.push((
                counters().scan_rows_visited - v0,
                counters().index_reads - r0,
            ));
        }};
    }
    measure!(rows_naming(d, &c.root).await.expect("naming"));
    measure!(over_object(d, &Object::Row(c.root)).await.expect("over"));
    measure!(over_object(d, &Object::Row(c.root)).await.expect("over"));
    measure!(over_object(d, &Object::Key("KA".to_owned()))
        .await
        .expect("over a key"));
    measure!(rows_by_family(d, &family_id("key:revocation"))
        .await
        .expect("family"));
    measure!(key_lane_of(d, &["KA".to_owned()]).await.expect("lane"));
    measure!(key_lane_of(d, &["KC".to_owned()]).await.expect("lane"));
    measure!(key_lane_of(d, &["nobody".to_owned()]).await.expect("lane"));
    measure!(key_lane_of(d, &["KO".to_owned()]).await.expect("lane"));
    measure!(rows_about(d, "S-c1").await.expect("about"));
    (answers, cost)
}

/// Every selector and every head the store serves is the scan's answer.
async fn the_indexes_answer_as_the_scan_does(d: &dyn FederationDirectory, c: &Cluster) {
    let scan = Scan::of(d).await.expect("whole scan");
    let missing = RowId([0xEE; 32]);
    let some = vec![c.root, c.chain[2], c.records[0], c.records[1], missing];
    let (a, rec) = (c.records[0], family_id("key:record"));
    let selectors = vec![
        RowSelector::Sub("S-c1".into()),
        RowSelector::Sub("KA".into()),
        RowSelector::Sub("nobody".into()),
        RowSelector::Signer(signer_ref()),
        RowSelector::Signer("not-an-identity-reference".into()),
        RowSelector::OccurrenceKey("KI".into()),
        RowSelector::OccurrenceKey("KOCC".into()),
        RowSelector::OccurrenceKey("KX".into()),
        RowSelector::LaneRows("KA".into()),
        RowSelector::LaneRows("KI".into()),
        RowSelector::LaneRows("KC".into()),
        RowSelector::LaneRows("S-c1".into()),
        RowSelector::Naming(c.root),
        RowSelector::Naming(a),
        RowSelector::Naming(c.records[2]),
        RowSelector::Naming(missing),
        RowSelector::TargetedByRecord(a),
        RowSelector::TargetedByRecord(c.root),
        RowSelector::Past(vec![c.chain[2]]),
        RowSelector::Past(some.clone()),
        RowSelector::Past(vec![c.attached]),
        RowSelector::Over(vec![c.root]),
        RowSelector::Over(vec![c.records[2]]),
        RowSelector::Over(some.clone()),
        RowSelector::OverIn(vec![c.root], vec![family_id("chat:general")]),
        RowSelector::OverIn(some, vec![rec]),
    ];
    for sel in selectors {
        let got = d.edition2_rows_where(&sel).await.expect("rows_where");
        let mut sorted = got.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(got, sorted, "{sel:?}: ascending, once each");
        assert_eq!(
            got.into_iter().collect::<BTreeSet<_>>(),
            scan.select(&sel),
            "{sel:?}"
        );
    }
    let mut ids: Vec<RowId> = scan.rows.keys().copied().collect();
    ids.push(missing);
    let heads = d.edition2_row_heads(&ids).await.expect("row_heads");
    assert!(!heads.contains_key(&missing), "a row not held has no head");
    for id in scan.rows.keys() {
        assert_eq!(
            heads.get(id),
            scan.head_of(id).as_ref(),
            "the head of {id:?}"
        );
    }
    // The attached head is a name; the occurrence row carries its key members.
    assert!(heads[&c.attached].names.contains(&c.records[2]));
    assert_eq!(heads[&c.occurrence].identity_key_id.as_deref(), Some("KI"));
    assert_eq!(
        heads[&c.occurrence].occurrence_key_id.as_deref(),
        Some("KOCC")
    );
}

/// The cluster over `noise` rows, in the store `dsn` names; every lookup
/// against the walk; the cost of each.
async fn run(dsn: &str, noise: u64) -> Vec<(u64, u64)> {
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x62; 32]),
        "scan-index".into(),
        None,
        None,
    ));
    let engine = Engine::with_signer(signer, dsn).await.expect("engine");
    let dir = engine.federation_directory();
    let d = dir.as_ref();
    let c = build(d, noise).await;
    let scan = Scan::of(d).await.expect("whole scan");

    // The answers are the walk's.
    let (answers, cost) = lookups(d, &c).await;
    let seeds = BTreeSet::from([c.root]);
    assert_eq!(answers[1], walk_descendants(&scan, &seeds));
    assert_eq!(
        answers[1],
        c.chain.iter().copied().collect::<BTreeSet<_>>(),
        "the chain over the root"
    );
    assert_eq!(answers[0], BTreeSet::from([c.chain[1]]));
    assert_eq!(answers[2], answers[1]);
    let about_ka: BTreeSet<RowId> = scan
        .rows
        .iter()
        .filter(|(_, r)| r.sub == "KA")
        .map(|(i, _)| *i)
        .collect();
    assert_eq!(answers[3], walk_descendants(&scan, &about_ka));
    assert_eq!(answers[4], BTreeSet::from([c.records[3]]));
    for (i, keys) in [["KA"], ["KC"], ["nobody"], ["KO"]].iter().enumerate() {
        let keys: Vec<String> = keys.iter().map(|k| (*k).to_owned()).collect();
        assert_eq!(answers[5 + i], walk_key_lane(&scan, &keys), "{keys:?}");
    }
    // KA's lane holds the record, the record that targets it, and the
    // revocation; KC's only its own record (the row that names it by its
    // attached head is no lane row); nobody's nothing; KO's the occurrence
    // row and the record of the key it names.
    assert_eq!(
        answers[5],
        BTreeSet::from([c.records[0], c.records[1], c.records[3]])
    );
    assert_eq!(answers[6], BTreeSet::from([c.records[2]]));
    assert!(answers[7].is_empty());
    assert!(answers[8].contains(&c.occurrence) && answers[8].len() == 2);
    assert!(
        !answers[8].contains(&c.foreign),
        "a row authored by another key is no lane row"
    );
    assert_eq!(answers[9].len(), 1);

    // signed_by_over and rows_by_signer are the walk's too.
    let me = signer_ref();
    let signed: BTreeSet<RowId> = scan
        .rows
        .iter()
        .filter(|(_, r)| r.keys.contains(&me))
        .map(|(i, _)| *i)
        .collect();
    assert_eq!(
        rows_by_signer(d, &me)
            .await
            .expect("by signer")
            .into_iter()
            .collect::<BTreeSet<_>>(),
        signed
    );
    assert_eq!(
        signed_by_over(d, std::slice::from_ref(&me), &Object::Row(c.root))
            .await
            .expect("signed by over")
            .into_iter()
            .collect::<BTreeSet<_>>(),
        answers[1]
    );

    the_indexes_answer_as_the_scan_does(d, &c).await;

    // One unrelated row changes no answer.
    row(d, 9_000 + noise, "chat:general", "N-extra", &[]).await;
    let (after, _) = lookups(d, &c).await;
    assert_eq!(after, answers, "an unrelated row changes no answer");
    cost
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lookup_reads_what_it_needs_and_answers_as_the_walk_did() {
    let mut costs = Vec::new();
    for noise in [20u64, 400] {
        let home = tempfile::tempdir().expect("tempdir");
        let dsn = format!("sqlite:///{}", home.path().join("idx.db").display());
        costs.push(run(&dsn, noise).await);
    }
    println!("(ROWS LOOKED AT, INDEX READS) at 20 and 400 noise rows: {costs:?}");
    assert_eq!(
        costs[0], costs[1],
        "a lookup looks at the same rows, with the same reads, in a store twenty times the size"
    );
    assert!(
        costs[1]
            .iter()
            .all(|(rows, reads)| *rows <= 16 && *reads <= 24),
        "and few: {:?}",
        costs[1]
    );
    #[cfg(feature = "postgres")]
    {
        match fresh_pg::fresh_pg().await {
            Some((dsn, base, name)) => {
                let pg = run(&dsn, 20).await;
                assert_eq!(pg, costs[0], "postgres reads what sqlite reads");
                fresh_pg::drop_pg(&base, &name).await;
            }
            None => eprintln!("postgres skipped: CIRIS_PERSIST_TEST_PG_URL unset"),
        }
    }
}
