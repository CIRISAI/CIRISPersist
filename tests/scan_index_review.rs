//! v62.7.0 (CIRISPersist#1330, the review of the indexed reads) — what the
//! first witnesses left out, each against the whole scan or a hand-computed
//! answer, on sqlite and, where `CIRIS_PERSIST_TEST_PG_URL` is set, postgres:
//!
//! - more than 400 seeds (the chunk split), a row voiced by several signers,
//!   and a cycle through the indexed closures;
//! - a row whose statements are no longer held is not walked through;
//! - a statement an older persist wrote after the open (`index_v = 0`) is read
//!   for its columns before an indexed read is served;
//! - a held statement that does not decode refuses every indexed read, as the
//!   whole-store scan did;
//! - a directory that keeps no generation (the capsule proxy) answers one read
//!   door from ONE whole scan.
//!
//! One test: the counters are the process's, and the last leg poisons its store.
#![cfg(all(feature = "sqlite", feature = "test-anchor"))]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_persist::ask::counters::counters;
use ciris_persist::ask::rows::{
    self, decode_statement, key_lane_of, over_object, rows_by_family, rows_naming, Error as Rows,
    Object, Scan,
};
use ciris_persist::federation::directory_double::FaultInjectingDirectory;
use ciris_persist::federation::edition2::index_reads::{RowSelector, ATTACHED_ROLE};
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

/// The identity reference of the key the seed makes.
fn signer_ref(seed: u8) -> String {
    let bytes = sign(
        seed,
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

/// A row of `family` about `sub` signed by `seed`, naming `names`.
async fn row_by(
    d: &dyn FederationDirectory,
    seed: u8,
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
    put(d, &sign(seed, sub, family, &map(p))).await
}

async fn row(
    d: &dyn FederationDirectory,
    n: u64,
    family: &str,
    sub: &str,
    names: &[(&str, RowId)],
) -> RowId {
    row_by(d, 0x31, n, family, sub, names, vec![]).await
}

/// A way to write the store's own tables, as an older persist (or a purge
/// that left a name behind) would: SQL with `{T}` (the table prefix), `{ID}`
/// and `{ID2}` (the first and second row id, as the dialect spells a byte
/// string) and `{BAD}` (bytes that do not decode).
enum Raw {
    Sqlite(std::path::PathBuf),
    #[cfg(feature = "postgres")]
    Pg(String),
}

impl Raw {
    async fn exec(&self, sql: &str, ids: &[RowId]) {
        let hex = |n: usize| ids.get(n).map(|i| hexs(&i.0)).unwrap_or_default();
        match self {
            Raw::Sqlite(path) => {
                let sql = sql
                    .replace("{T}", "")
                    .replace("{ID2}", &format!("x'{}'", hex(1)))
                    .replace("{ID}", &format!("x'{}'", hex(0)))
                    .replace("{BAD}", "x'00'");
                let c = rusqlite::Connection::open(path).expect("open the file");
                c.busy_timeout(std::time::Duration::from_secs(20))
                    .expect("busy timeout");
                c.execute_batch(&sql).expect("raw sqlite");
            }
            #[cfg(feature = "postgres")]
            Raw::Pg(dsn) => {
                let sql = sql
                    .replace("{T}", "cirislens.")
                    .replace("{ID2}", &format!("'\\x{}'::bytea", hex(1)))
                    .replace("{ID}", &format!("'\\x{}'::bytea", hex(0)))
                    .replace("{BAD}", "'\\x00'::bytea");
                let (c, conn) = tokio_postgres::connect(dsn, tokio_postgres::NoTls)
                    .await
                    .expect("connect");
                tokio::spawn(conn);
                c.batch_execute(&sql).await.expect("raw postgres");
            }
        }
    }
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

async fn selected(d: &dyn FederationDirectory, sel: &RowSelector) -> BTreeSet<RowId> {
    d.edition2_rows_where(sel)
        .await
        .expect("rows_where")
        .into_iter()
        .collect()
}

/// More than 400 seeds: the closures and the heads are asked in chunks, and
/// the answer is the scan's.
async fn chunks(d: &dyn FederationDirectory) {
    let mut parents = Vec::new();
    let mut children = Vec::new();
    for i in 0..5u64 {
        let p = row(d, 2_000 + i, "chat:general", &format!("P-{i}"), &[]).await;
        let c = row(
            d,
            2_100 + i,
            "key:record",
            &format!("C-{i}"),
            &[("prev", p)],
        )
        .await;
        parents.push(p);
        children.push(c);
    }
    // Two real seeds first, 400 ids held by nobody, three real seeds last:
    // the two chunks of 400 each hold some.
    let mut seeds: Vec<RowId> = parents[..2].to_vec();
    seeds.extend((0..400u16).map(|i| {
        let mut b = [0xEE; 32];
        b[..2].copy_from_slice(&i.to_be_bytes());
        RowId(b)
    }));
    seeds.extend_from_slice(&parents[2..]);
    assert!(seeds.len() > 400, "past one chunk");
    let scan = Scan::of(d).await.expect("whole scan");
    for sel in [
        RowSelector::Over(seeds.clone()),
        RowSelector::OverIn(seeds.clone(), vec![family_id("key:record")]),
        RowSelector::Past(seeds.clone()),
    ] {
        let got = selected(d, &sel).await;
        assert_eq!(got, scan.select(&sel), "{sel:?}");
    }
    let over = selected(d, &RowSelector::Over(seeds.clone())).await;
    assert!(
        children.iter().all(|c| over.contains(c)),
        "every child over a seed, whichever chunk its seed was in"
    );
    let heads = d.edition2_row_heads(&seeds).await.expect("heads");
    assert_eq!(heads.len(), 5, "only the held seeds have a head");
    for (id, h) in &heads {
        assert_eq!(Some(h), scan.head_of(id).as_ref());
    }
}

/// A row voiced by two signers is found under each, and its head holds both.
async fn signers(d: &dyn FederationDirectory) {
    let (k1, k2) = (signer_ref(0x41), signer_ref(0x42));
    let both = row_by(d, 0x41, 3_000, "chat:general", "V-both", &[], vec![]).await;
    let again = row_by(d, 0x42, 3_000, "chat:general", "V-both", &[], vec![]).await;
    assert_eq!(both, again, "one row, two voices");
    let only2 = row_by(d, 0x42, 3_001, "chat:general", "V-two", &[], vec![]).await;
    let scan = Scan::of(d).await.expect("whole scan");
    let s1 = selected(d, &RowSelector::Signer(k1.clone())).await;
    let s2 = selected(d, &RowSelector::Signer(k2.clone())).await;
    assert!(s1.contains(&both) && s2.contains(&both));
    assert!(!s1.contains(&only2) && s2.contains(&only2));
    assert_eq!(s1, scan.select(&RowSelector::Signer(k1.clone())));
    assert_eq!(s2, scan.select(&RowSelector::Signer(k2.clone())));
    let heads = d.edition2_row_heads(&[both]).await.expect("heads");
    assert_eq!(heads[&both].keys, BTreeSet::from([k1, k2]), "both voices");
    assert_eq!(Some(&heads[&both]), scan.head_of(&both).as_ref());
}

/// A cycle among the names (written raw: row ids are content hashes, so no
/// signed row can name one of its own descendants): the closures end, and
/// hold the cycle once.
async fn cycle(d: &dyn FederationDirectory, raw: &Raw) {
    let root = row(d, 4_000, "chat:general", "Y-root", &[]).await;
    let c1 = row(d, 4_001, "chat:general", "Y-c1", &[("prev", root)]).await;
    let c2 = row(d, 4_002, "chat:general", "Y-c2", &[("prev", c1)]).await;
    let cyc: BTreeSet<RowId> = BTreeSet::from([root, c1, c2]);
    assert_eq!(selected(d, &RowSelector::Over(vec![root])).await, cyc);
    // root now names c2.
    raw.exec(
        "INSERT INTO {T}ceg_row_names (row_id, named_row_id, role) VALUES ({ID}, {ID2}, 'prev')",
        &[root, c2],
    )
    .await;
    let limit = std::time::Duration::from_secs(30);
    for sel in [
        RowSelector::Over(vec![root]),
        RowSelector::Over(vec![c2]),
        RowSelector::OverIn(vec![c1], vec![family_id("chat:general")]),
        RowSelector::Past(vec![root]),
        RowSelector::Past(vec![c2]),
    ] {
        let got = tokio::time::timeout(limit, selected(d, &sel))
            .await
            .expect("the closure ends");
        assert_eq!(got, cyc, "{sel:?}: the cycle, once each");
    }
}

#[cfg_attr(not(feature = "ceg-under-test"), allow(unused_variables))]
async fn delete_row(e: &Engine, raw: &Raw, row: RowId) {
    #[cfg(feature = "ceg-under-test")]
    if let ciris_persist::BackendDispatch::Ceg(b) = e.backend() {
        assert_eq!(b.for_tests().erase_row(&row.0).await.expect("erase"), 1);
        return;
    }
    let delete = "DELETE FROM {T}ceg_statements WHERE row_id = {ID}";
    raw.exec(delete, &[row]).await;
}

/// The CEG store in place of [`undecodable`]: a statement whose text is damaged is missing until it is put again, and
/// the reads of all others go on.
#[cfg(feature = "ceg-under-test")]
async fn damaged(d: &dyn FederationDirectory, b: &ciris_persist::store::ceg::CegBackend) {
    let other = row(d, 7_001, "chat:general", "U-other", &[]).await;
    let x = row(d, 7_000, "chat:general", "U-x", &[("prev", other)]).await;
    let sub = |s: &str| RowSelector::Sub(s.into());
    let over = BTreeSet::from([other]);
    assert!(rows::over(d, &over).await.expect("over").contains(&x));
    b.for_tests().damage_row(&x.0).await.expect("damage");
    let heads = rows::heads(d, &[x, other]).await.expect("heads");
    assert!(heads.contains_key(&other) && !heads.contains_key(&x));
    let found = rows::select(d, &sub("U-other")).await.expect("select");
    assert_eq!(found, BTreeSet::from([other]));
    let scan = Scan::of(d).await.expect("the whole scan");
    assert!(scan.rows.contains_key(&other) && !scan.rows.contains_key(&x));
    // put again, it is there again
    let again = row(d, 7_000, "chat:general", "U-x", &[("prev", other)]).await;
    assert_eq!(again, x);
    assert!(rows::heads(d, &[x]).await.expect("heads").contains_key(&x));
    assert!(rows::over(d, &over).await.expect("over").contains(&x));
}

/// P names S and Q names P; P's statements are gone and its name rows are not.
/// A walk goes through held rows only.
async fn purged(e: &Engine, d: &dyn FederationDirectory, raw: &Raw) {
    let s = row(d, 5_000, "chat:general", "Z-s", &[]).await;
    let p = row(d, 5_001, "chat:general", "Z-p", &[("prev", s)]).await;
    let q = row(d, 5_002, "chat:general", "Z-q", &[("prev", p)]).await;
    assert_eq!(
        selected(d, &RowSelector::Over(vec![s])).await,
        BTreeSet::from([s, p, q])
    );
    delete_row(e, raw, p).await;
    assert_eq!(
        selected(d, &RowSelector::Over(vec![s])).await,
        BTreeSet::from([s]),
        "nothing over s: p is not held"
    );
    assert!(
        selected(d, &RowSelector::Naming(s)).await.is_empty(),
        "p no longer names s"
    );
    let past_q = selected(d, &RowSelector::Past(vec![q])).await;
    assert_eq!(
        past_q,
        BTreeSet::from([q, p]),
        "q's past ends at p, which names nothing held"
    );
    let scan = Scan::of(d).await.expect("whole scan");
    for sel in [
        RowSelector::Over(vec![s]),
        RowSelector::Naming(s),
        RowSelector::Past(vec![q]),
        RowSelector::OverIn(vec![s], vec![family_id("chat:general")]),
    ] {
        assert_eq!(selected(d, &sel).await, scan.select(&sel), "{sel:?}");
    }
}

/// A statement written after the open by a persist that did not know the
/// columns is read for them before an indexed read is served.
async fn old_writer(d: &dyn FederationDirectory, raw: &Raw) {
    let x = row_by(
        d,
        0x31,
        6_000,
        "identity:occurrence",
        "KO-old",
        &[],
        vec![
            ("identity_key_id", t("KI-old")),
            ("occurrence_key_id", t("KOCC-old")),
        ],
    )
    .await;
    let y = row_by(
        d,
        0x31,
        6_001,
        "chat:general",
        "S-old",
        &[],
        vec![("attached_head_digest", Value::Bytes(x.0.to_vec()))],
    )
    .await;
    let strip = |role: bool| {
        format!(
            "UPDATE {{T}}ceg_statements SET identity_key_id = NULL, occurrence_key_id = NULL, \
             index_v = 0 WHERE row_id = {{ID}};{}",
            if role {
                format!(" DELETE FROM {{T}}ceg_row_names WHERE row_id = {{ID}} AND role = '{ATTACHED_ROLE}';")
            } else {
                String::new()
            }
        )
    };
    raw.exec(&strip(false), &[x]).await;
    raw.exec(&strip(true), &[y]).await;
    let stripped = d.edition2_generation().await.expect("generation");
    // A head read.
    let heads = d.edition2_row_heads(&[x, y]).await.expect("heads");
    assert_eq!(heads[&x].identity_key_id.as_deref(), Some("KI-old"));
    assert_eq!(heads[&x].occurrence_key_id.as_deref(), Some("KOCC-old"));
    assert!(heads[&y].names.contains(&x), "the attached head is a name");
    let after = d.edition2_generation().await.expect("generation");
    assert_ne!(
        stripped.map(|g| g.token),
        after.map(|g| g.token),
        "reading them moved the generation, so a kept head is read again"
    );
    // A selector read, on a second such row.
    raw.exec(&strip(false), &[x]).await;
    let found = selected(d, &RowSelector::OccurrenceKey("KI-old".into())).await;
    assert_eq!(found, BTreeSet::from([x]));
    raw.exec(&strip(true), &[y]).await;
    assert!(selected(d, &RowSelector::Naming(x)).await.contains(&y));
    // And through the lookups the seat makes.
    let scan = Scan::of(d).await.expect("whole scan");
    assert_eq!(
        rows_naming(d, &x)
            .await
            .expect("naming")
            .into_iter()
            .collect::<BTreeSet<_>>(),
        scan.naming(&x)
    );
}

/// A held statement that does not decode refuses the indexed reads, with the
/// refusal the scan gave.
async fn undecodable(d: &dyn FederationDirectory, raw: &Raw) {
    let x = row(d, 7_000, "chat:general", "U-x", &[]).await;
    let other = row(d, 7_001, "chat:general", "U-other", &[]).await;
    raw.exec(
        "UPDATE {T}ceg_statements SET bytes = {BAD}, index_v = 0 WHERE row_id = {ID}",
        &[x],
    )
    .await;
    let refused = |what: &str, e: Rows| match e {
        Rows::Undecodable { row, .. } => assert_eq!(row, x, "{what}: names the row"),
        other => panic!("{what}: expected Undecodable, got {other:?}"),
    };
    // The first read finds the statement waiting, reads it, marks it so.
    refused(
        "heads",
        rows::heads(d, &[other]).await.expect_err("heads refuse"),
    );
    refused(
        "heads, again",
        rows::heads(d, &[x]).await.expect_err("heads refuse"),
    );
    refused(
        "select",
        rows::select(d, &RowSelector::Sub("U-other".into()))
            .await
            .expect_err("select refuses"),
    );
    refused(
        "over",
        rows::over(d, &BTreeSet::from([other]))
            .await
            .expect_err("over refuses"),
    );
    refused(
        "key lane",
        key_lane_of(d, &["KA".to_owned()])
            .await
            .expect_err("the key lane refuses"),
    );
    // The whole scan refused as well; the indexed reads are no looser.
    assert!(
        matches!(Scan::of(d).await, Err(Rows::Undecodable { .. })),
        "the whole scan refuses"
    );
}

/// A directory that keeps no generation answers one read door from one scan.
async fn no_generation(inner: Arc<dyn FederationDirectory>) {
    let root = row(inner.as_ref(), 8_000, "chat:general", "G-root", &[]).await;
    row(
        inner.as_ref(),
        8_001,
        "chat:general",
        "G-c1",
        &[("prev", root)],
    )
    .await;
    row(inner.as_ref(), 8_002, "key:record", "KG", &[]).await;
    let dbl = FaultInjectingDirectory::new(inner.clone()).without_generation();
    let since = |d: &FaultInjectingDirectory| d.calls_of("edition2_statements_since");

    // What one whole scan costs in store reads.
    let (c0, b0) = (since(&dbl), counters().scans_built);
    Scan::of(&dbl).await.expect("one scan");
    let (one, built) = (since(&dbl) - c0, counters().scans_built - b0);
    assert_eq!(built, 1);
    assert!(one >= 1, "a scan reads the store");

    // One door: every lookup in it, one scan.
    let (c0, b0) = (since(&dbl), counters().scans_built);
    let in_door = rows::held(&dbl, async {
        let a = key_lane_of(&dbl, &["KG".to_owned()]).await.expect("lane");
        let b = key_lane_of(&dbl, &["KG".to_owned(), "nobody".to_owned()])
            .await
            .expect("lane");
        let c = over_object(&dbl, &Object::Row(root)).await.expect("over");
        let d = rows_naming(&dbl, &root).await.expect("naming");
        let e = rows_by_family(&dbl, &family_id("key:record"))
            .await
            .expect("family");
        let f = rows::heads(&dbl, &[root]).await.expect("heads");
        (a, b, c, d, e, f.len())
    })
    .await;
    assert_eq!(
        (since(&dbl) - c0, counters().scans_built - b0),
        (one, 1),
        "one whole scan for the door, not one per lookup"
    );
    // The same answers as the indexed directory.
    let direct = (
        key_lane_of(inner.as_ref(), &["KG".to_owned()])
            .await
            .expect("lane"),
        over_object(inner.as_ref(), &Object::Row(root))
            .await
            .expect("over"),
        rows_naming(inner.as_ref(), &root).await.expect("naming"),
    );
    assert_eq!(
        (&in_door.0, &in_door.2, &in_door.3),
        (&direct.0, &direct.1, &direct.2)
    );
    assert_eq!(in_door.0, in_door.1, "a key nobody holds adds nothing");
    assert_eq!(in_door.5, 1);

    // A key lane alone is a door of its own: one scan, however many keys.
    let (c0, b0) = (since(&dbl), counters().scans_built);
    key_lane_of(&dbl, &["KG".to_owned(), "KA".to_owned(), "KB".to_owned()])
        .await
        .expect("lane");
    assert_eq!((since(&dbl) - c0, counters().scans_built - b0), (one, 1));

    // A write storm: the generation moves at every read. The lane is run
    // three times (each over the newest state), then the last run's answer is
    // returned and `key_lane_unsettled` counted: no whole-store read, no whole
    // scan, the oracle's answer.
    let keys = ["KG".to_owned(), "KA".to_owned()];
    let index_reads = |d: &FaultInjectingDirectory| {
        d.calls_of("edition2_row_heads") + d.calls_of("edition2_rows_where")
    };
    // One quiet run's index reads (twice: the second is over a warm cache,
    // as the storm's runs are).
    let calm = FaultInjectingDirectory::new(inner.clone());
    key_lane_of(&calm, &keys).await.expect("calm lane");
    let r0 = index_reads(&calm);
    key_lane_of(&calm, &keys).await.expect("calm lane again");
    let quiet = index_reads(&calm) - r0;
    assert!(quiet >= 1, "a quiet run reads the indexes");
    let storm = FaultInjectingDirectory::new(inner.clone()).with_moving_generation();
    let (c0, b0, u0) = (
        since(&storm),
        counters().scans_built,
        counters().key_lane_unsettled,
    );
    let got = key_lane_of(&storm, &keys).await.expect("lane in a storm");
    assert_eq!(
        since(&storm) - c0,
        0,
        "no whole-store read in a write storm"
    );
    assert_eq!(counters().scans_built - b0, 0, "no whole scan in a storm");
    assert_eq!(
        counters().key_lane_unsettled - u0,
        1,
        "an unsettled lane is counted once"
    );
    assert_eq!(index_reads(&storm), 3 * quiet, "exactly three runs");
    let scan = Scan::of(inner.as_ref()).await.expect("whole scan");
    let want = key_lane_of(
        &FaultInjectingDirectory::new(inner.clone()).without_generation(),
        &keys,
    )
    .await
    .expect("oracle lane");
    assert_eq!(got, want, "a storm answers what a quiet store does");
    assert!(!got.is_empty() && got.iter().all(|i| scan.rows.contains_key(i)));
}

async fn leg(dsn: &str, raw: Raw) {
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x62; 32]),
        "scan-review".into(),
        None,
        None,
    ));
    let engine = Engine::with_signer(signer, dsn).await.expect("engine");
    let dir = engine.federation_directory();
    let d = dir.as_ref();
    chunks(d).await;
    signers(d).await;
    #[cfg(feature = "ceg-under-test")]
    if let ciris_persist::BackendDispatch::Ceg(b) = engine.backend() {
        // `cycle` and `old_writer` write rows into SQL's index that no statement gives. This index is made from the
        // statements alone, and is made again when its rule changes, so neither can be here.
        purged(&engine, d, &raw).await;
        no_generation(dir.clone()).await;
        damaged(d, b).await;
        return;
    }
    cycle(d, &raw).await;
    purged(&engine, d, &raw).await;
    old_writer(d, &raw).await;
    if matches!(raw, Raw::Sqlite(_)) {
        no_generation(dir.clone()).await;
    }
    undecodable(d, &raw).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_reviewed_reads() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = home.path().join("review.db");
    let dsn = format!("sqlite:///{}", path.display());
    leg(&dsn, Raw::Sqlite(path)).await;
    #[cfg(feature = "postgres")]
    match fresh_pg::fresh_pg().await {
        Some((dsn, base, name)) => {
            leg(&dsn, Raw::Pg(dsn.clone())).await;
            fresh_pg::drop_pg(&base, &name).await;
        }
        None => eprintln!("postgres skipped: CIRIS_PERSIST_TEST_PG_URL unset"),
    }
}
