//! What MOVE.md measured. Copy it to `tests/`, then see `README.md` here.
#![cfg(all(feature = "sqlite", feature = "ceg", feature = "ceg-under-test"))]
use ceg_store::store::{Settings, Store, Text};
use ceg_store::types::{Key, Put, Reading, Rule};
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::index_reads::RowSelector;
use ciris_persist::federation::edition2::names::{names_of, RowId};
use ciris_persist::federation::edition2::receipts::{receipts_of, with_receipts};
use ciris_persist::federation::edition2::store::{placement_of, put_row_sqlite};
use ciris_persist::federation::FederationDirectory;
use ciris_persist::store::{ceg::CegBackend, sqlite::SqliteBackend, Backend};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::{identity_ref, row_ref, sign_row_statement};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fmt::Debug, future::Future, path::Path, time::Instant};

fn t(s: impl Into<String>) -> Value { Value::Text(s.into()) }
fn rnd(n: u64, k: u64) -> u64 { let h = Sha256::digest([n.to_be_bytes(), k.to_be_bytes()].concat()); u64::from_be_bytes(h[..8].try_into().unwrap()) }
fn skew(r: u64, n: f64) -> u64 { (n.powf((r >> 11) as f64 / (1u64 << 53) as f64) - 1.0) as u64 }

/// The stand-in for Persist's rule, which is private: as many keys and names, read from the same decode.
struct Like;
impl Rule for Like {
    fn version(&self) -> u64 { 7 }
    fn read(&self, s: &[u8]) -> Reading {
        let Ok(r) = decode_statement(s) else { return Reading::default() };
        let k = |what: &str, x: &str| -> Key { Sha256::digest(format!("{what}/{x}"))[..16].try_into().unwrap() };
        let _ = placement_of(&r);
        Reading { names: names_of(&r.payload).unwrap_or_default().into_iter().map(|n| n.row.0).collect(),
            keys: vec![k("f", &r.family), k("fs", &format!("{}{}", r.family, r.sub)), k("s", &hex::encode(r.kid))],
            by_row: vec![k("p", &r.sub)], room: None }
    }
}
fn receipt(n: u8) -> Vec<u8> {
    let vdp = Value::Map(vec![(Value::int(-1), Value::Array(vec![Value::Bytes(vec![n])]))]);
    cde::encode(&Value::Tag(18, Box::new(Value::Array(vec![Value::Bytes(vec![0xa0]), Value::Map(vec![(Value::int(396), vdp)]), Value::Null, Value::Bytes(vec![n; 64])]))))
}
fn size(p: &Path) -> u64 {
    std::fs::read_dir(p).unwrap().map(|e| { let e = e.unwrap(); if e.path().is_dir() { size(&e.path()) } else { e.metadata().unwrap().len() } }).sum()
}
fn said(what: &str, n: usize, at: Instant) {
    let s = at.elapsed().as_secs_f64();
    println!("{what:44} {n:>9} asked {s:>8.2} s {:>9.1} us each", s * 1e6 / n.max(1) as f64);
}
/// Ask both the same and compare the whole answers.
async fn both<Q, A: PartialEq + Debug, FA: Future<Output = A>, FB: Future<Output = A>>(what: &str, qs: Vec<Q>, a: impl Fn(&Q) -> FA, b: impl Fn(&Q) -> FB) {
    let (mut ta, mut tb) = (0.0, 0.0);
    for q in &qs {
        let s = Instant::now(); let x = a(q).await; ta += s.elapsed().as_secs_f64();
        let s = Instant::now(); let y = b(q).await; tb += s.elapsed().as_secs_f64();
        assert!(x == y, "{what} differs");
    }
    println!("compared {what:30} {:>8} asked  both {:>7.2} s  ({:.1} us one question on both)", qs.len(), ta + tb, (ta + tb) * 1e6 / qs.len().max(1) as f64);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn how_long_a_move_takes() {
    let n: u64 = std::env::var("ROWS").unwrap().parse().unwrap();
    let home = tempfile::tempdir_in(std::env::var("AT").unwrap()).unwrap();
    let (db, folder) = (home.path().join("old.db"), home.path().join("new"));
    let sq = SqliteBackend::open(db.display().to_string()).await.unwrap();
    sq.run_migrations().await.unwrap();
    // rows of about 4.5 KB: 40 keys, 60 families, 800 subjects
    let keys: Vec<_> = (0..40u8).map(|k| ciris_crypto::composite::CompositeSigningKey::from_seeds(&[k + 1; 32], &[k + 101; 32])).collect();
    let me = |k: u64| format!("urn:ietf:params:oauth:ckt:sha-256:person-{k}");
    let mut conn = rusqlite::Connection::open(&db).unwrap();
    let at = Instant::now();
    let mut ids: Vec<RowId> = vec![];
    let mut from = 0;
    while from < n {
        let part: Vec<u64> = (from..(from + 400).min(n)).collect();
        // named rows are of an earlier part, so that four threads can sign
        let one = |i: u64| {
            let k = skew(rnd(i, 1), 40.0);
            let mut p = vec![(t("asserted_at"), Value::Uint(1_700_000_000_000 + i)), (t("author"), t(me(k))), (t("n"), Value::Uint(i)), (t("pad"), Value::Bytes((0..23).flat_map(|j| rnd(i, 100 + j).to_be_bytes()).collect::<Vec<_>>().repeat(3)))];
            if !ids.is_empty() {
                let mut named: Vec<RowId> = (0..1 + rnd(i, 2) % 3).map(|j| ids[(ids.len() as u64 - 1 - skew(rnd(i, 10 + j), ids.len() as f64)) as usize]).collect();
                named.sort_unstable(); named.dedup();
                let cites = Value::Array(named.iter().map(|r| row_ref(&r.0)).collect());
                let refs = if i % 20 == 0 { Value::Map(vec![(t("target"), row_ref(&named[0].0))]) } else { Value::Map(vec![(t("also"), Value::Map(vec![(t("cites"), cites)]))]) };
                p.push((t("refs"), refs));
            }
            let b = sign_row_statement(&keys[k as usize], &me(k), &me(skew(rnd(i, 3), 800.0)), "scores", &format!("chat:room-{}", skew(rnd(i, 4), 60.0)), &Value::Map(p), vec![]).unwrap();
            decode_statement(&b).unwrap()
        };
        let rows: Vec<_> = std::thread::scope(|s| {
            let hs: Vec<_> = part.chunks(100).map(|c| { let one = &one; s.spawn(move || c.iter().map(|i| one(*i)).collect::<Vec<_>>()) }).collect();
            hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
        });
        let tx = conn.transaction().unwrap();
        for r in &rows { assert!(put_row_sqlite(&tx, r).unwrap()); ids.push(r.row_id); }
        tx.commit().unwrap();
        from += 400;
    }
    said("(made and filled into SQLite)", n as usize, at);
    // a receipt comes later to one in a hundred
    for i in (0..n as usize).step_by(100) {
        let held = sq.edition2_voices(&ids[i]).await.unwrap().remove(0);
        let more = with_receipts(&held, &[receipt(i as u8)]).unwrap();
        assert!(!sq.put_edition2_statement(&decode_statement(&more).unwrap()).await.unwrap());
    }
    // and one in 200 goes again
    for i in (50..n as usize).step_by(200) { conn.execute("DELETE FROM ceg_statements WHERE row_id=?1", [&ids[i].0[..]]).unwrap(); conn.execute("DELETE FROM ceg_row_names WHERE row_id=?1", [&ids[i].0[..]]).unwrap(); }
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)").ok();

    // ---- the move of the statements
    let whole = Instant::now();
    let at = Instant::now();
    let list: Vec<(Vec<u8>, Vec<u8>, i64, i64)> = conn.prepare("SELECT statement_id,row_id,first_held_us,admitted_us FROM ceg_statements ORDER BY first_held_us, statement_id").unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap().collect::<Result<_, _>>().unwrap();
    said("the list of ids, in order of arrival", list.len(), at);
    assert!(list.windows(2).all(|w| w[0].2 < w[1].2), "first held always rises");
    let (new, _) = Store::open_folder(&folder, Like, Settings::default()).unwrap();
    let (mut read, mut check, mut put) = (0.0, 0.0, 0.0);
    let mut merged: Vec<([u8; 32], Vec<u8>)> = vec![];
    let mut texts = 0u64;
    for part in list.chunks(256) {
        let at = Instant::now();
        let mut st = conn.prepare_cached("SELECT bytes FROM ceg_statements WHERE statement_id=?1").unwrap();
        let bytes: Vec<Vec<u8>> = part.iter().map(|p| st.query_row([&p.0], |r| r.get(0)).unwrap()).collect();
        read += at.elapsed().as_secs_f64();
        let at = Instant::now();
        for (p, b) in part.iter().zip(&bytes) {
            let r = decode_statement(b).unwrap();
            assert!(r.statement_id[..] == p.0[..] && r.row_id.0[..] == p.1[..]);
            texts += b.len() as u64;
            if p.2 != p.3 { let mut v = p.3.to_be_bytes().to_vec(); for r in receipts_of(b) { v.extend((r.len() as u64).to_be_bytes()); v.extend(r); } merged.push((r.statement_id, v)); }
        }
        check += at.elapsed().as_secs_f64();
        let at = Instant::now();
        let puts: Vec<Put> = part.iter().zip(&bytes).map(|(p, b)| Put { statement: p.0[..].try_into().unwrap(), row: p.1[..].try_into().unwrap(), first_held: p.2 as u64, bytes: b }).collect();
        new.put(&puts).unwrap();
        put += at.elapsed().as_secs_f64();
    }
    println!("read {read:.2} s, ids checked {check:.2} s, put {put:.2} s");
    said("all statements moved", list.len(), whole);
    let at = Instant::now();
    for p in &list { let v = new.statement(p.0[..].try_into().unwrap()).unwrap().unwrap(); let b: Vec<u8> = conn.prepare_cached("SELECT bytes FROM ceg_statements WHERE statement_id=?1").unwrap().query_row([&p.0], |r| r.get(0)).unwrap();
        assert!(matches!(v.text, Text::Whole(x) if x == b) && v.held.first_held == p.2 as u64); }
    said("every text compared, byte for byte", list.len(), at);
    new.close().unwrap();
    let mb = |b: u64| b as f64 / 1e6;
    println!("texts {:.1} MB; old file {:.1} MB; new folder {:.1} MB, of it index {:.1} MB; merged {}", mb(texts), mb(std::fs::metadata(&db).unwrap().len()), mb(size(&folder)), mb(std::fs::metadata(folder.join("index")).unwrap().len()), merged.len());
    let at = Instant::now();
    let b = CegBackend::open(&folder).await.unwrap();
    said("the index made with Persist's own rule", list.len(), at);
    let at = Instant::now();
    for (id, v) in &merged { b.for_tests().put_fact("RECEIPTS", id, v).await.unwrap(); }
    said("merged receipts, one commit each", merged.len(), at);
    drop(b);
    let b = CegBackend::open(&folder).await.unwrap();
    println!("new folder now {:.1} MB, of it index {:.1} MB", mb(size(&folder)), mb(std::fs::metadata(folder.join("index")).unwrap().len()));

    // ---- every answer of the statements
    let whole = Instant::now();
    let mut subs = BTreeSet::new(); let mut fams = BTreeSet::new(); let mut pairs = BTreeSet::new(); let mut kids = BTreeSet::new(); let mut wrote = BTreeSet::new();
    for p in &list { let r = decode_statement(&sq.edition2_statement(p.0[..].try_into().unwrap()).await.unwrap().unwrap()).unwrap();
        pairs.insert((r.family.clone(), r.sub.clone())); if let Some(a) = r.author.clone() { wrote.insert((r.family.clone(), a.clone())); subs.insert(a); } subs.insert(r.sub.clone()); fams.insert(r.family.clone()); kids.insert(identity_ref(&r.kid)); }
    said("the arguments gathered", list.len(), whole);
    let (a, b) = (&sq, &b);
    let sid: Vec<[u8; 32]> = list.iter().map(|p| p.0[..].try_into().unwrap()).collect();
    let v = |x: &BTreeSet<String>| x.iter().cloned().collect::<Vec<_>>();
    macro_rules! ask { ($what:expr, $qs:expr, |$d:ident, $q:ident| $e:expr) => { both($what, $qs, |$q| { let $d = a; let $q = $q.clone(); async move { $e.await.map_err(|e| e.to_string()) } }, |$q| { let $d = b; let $q = $q.clone(); async move { $e.await.map_err(|e| e.to_string()) } }).await } }
    ask!("statement", sid.clone(), |d, q| d.edition2_statement(&q));
    ask!("voices", ids.clone(), |d, q| d.edition2_voices(&q));
    ask!("first_held_each", ids.clone(), |d, q| d.edition2_first_held_each(&q));
    ask!("heads, by 200", ids.chunks(200).map(<[_]>::to_vec).collect::<Vec<_>>(), |d, q| d.edition2_row_heads(&q));
    ask!("where_naming", ids.clone(), |d, q| d.edition2_rows_where(&RowSelector::Naming(q)));
    for role in ["target", "also:cites"] { ask!(&format!("naming {role}"), ids.clone(), |d, q| d.edition2_rows_naming(&q, role)); }
    ask!("where_targeted_by_record", ids.clone(), |d, q| d.edition2_rows_where(&RowSelector::TargetedByRecord(q)));
    ask!("where_targeting", vec![()], |d, q| { let _ = q; d.edition2_rows_where(&RowSelector::Targeting) });
    ask!("where_sub", v(&subs), |d, q| d.edition2_rows_where(&RowSelector::Sub(q)));
    ask!("where_signer", v(&kids), |d, q| d.edition2_rows_where(&RowSelector::Signer(q)));
    ask!("where_lane", v(&subs), |d, q| d.edition2_rows_where(&RowSelector::LaneRows(q)));
    ask!("family", v(&fams), |d, q| d.edition2_rows_of_family(&q));
    ask!("subs_of_family", v(&fams), |d, q| d.edition2_subs_of_family(&q, None, 100_000));
    ask!("about", pairs.iter().cloned().collect::<Vec<_>>(), |d, q| d.edition2_statements_about(&q.0, &q.1));
    ask!("authored_in_family", wrote.iter().cloned().collect::<Vec<_>>(), |d, q| d.edition2_rows_authored_in_family(&q.0, &q.1));
    ask!("of_key", v(&subs), |d, q| d.edition2_rows_of_key(&q, None, 1_000_000));
    ask!("open_of_key", v(&subs), |d, q| d.edition2_rows_open_of_key(&q, None, 1_000_000));
    let at = Instant::now();
    let (mut c, mut k) = (None, 0);
    loop { let (x, y) = (a.edition2_statements_since(c.as_ref(), 1000).await.unwrap(), b.edition2_statements_since(c.as_ref(), 1000).await.unwrap()); assert!(x == y, "the feed differs"); k += x.len(); let Some(l) = x.last() else { break }; c = Some(l.cursor); }
    said("the whole feed, page by page", k, at);
    let at = Instant::now();
    let (mut c, mut k) = (None::<[u8; 32]>, 0);
    loop { let (x, y) = (a.edition2_statement_ids_since(c.as_ref(), 1000).await.unwrap(), b.edition2_statement_ids_since(c.as_ref(), 1000).await.unwrap()); assert!(x == y); k += x.len(); let Some(l) = x.last() else { break }; c = Some(hex::decode(l).unwrap().try_into().unwrap()); }
    said("every id, page by page", k, at);
    println!("all of that: {:.1} s", whole.elapsed().as_secs_f64());
    // the walks: a sample, to see what one costs
    let some: Vec<Vec<RowId>> = (0..20).map(|i| vec![ids[(rnd(i, 77) % n) as usize]]).collect();
    ask!("where_past (20 of them)", some.clone(), |d, q| d.edition2_rows_where(&RowSelector::Past(q)));
    ask!("where_over (20 of them)", some, |d, q| d.edition2_rows_where(&RowSelector::Over(q)));
    if let Ok(to) = std::env::var("KEEP") { drop(conn); std::fs::copy(&db, to).unwrap(); }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn a_mark_in_the_history_shuts_this_release_out() {
    let home = tempfile::tempdir_in(std::env::var("AT").unwrap()).unwrap();
    let p = home.path().join("old.db").display().to_string();
    let sq = SqliteBackend::open(p.clone()).await.unwrap(); sq.run_migrations().await.unwrap(); drop(sq);
    let c = rusqlite::Connection::open(&p).unwrap();
    let t: i64 = c.query_row("SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'", [], |r| r.get(0)).unwrap();
    println!("tables of a new store: {t}; sqlite {}", rusqlite::version());
    let o: Vec<String> = c.prepare("PRAGMA compile_options").unwrap().query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).filter(|o: &String| o.contains("STAT") || o.contains("SECURE") || o.contains("TEMP")).collect();
    println!("{o:?}");
    c.execute("INSERT INTO refinery_schema_history (version,name,applied_on,checksum) VALUES (9000,'moved_to_the_ceg_store','2026-12-29T00:00:00Z','1')", []).unwrap(); drop(c);
    let sq = SqliteBackend::open(p.clone()).await; println!("open: {:?}", sq.as_ref().map(|_| ()).map_err(|e| e.to_string()));
    if let Ok(sq) = sq { println!("migrations: {:?}", sq.run_migrations().await.map_err(|e| e.to_string())); }
    let c = rusqlite::Connection::open(&p).unwrap();
    println!("tables after it: {}", c.query_row("SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'", [], |r| r.get::<_, i64>(0)).unwrap());
}

#[test]
#[ignore]
fn the_planners_samples_keep_what_was_deleted() {
    let home = tempfile::tempdir_in(std::env::var("AT").unwrap()).unwrap();
    let c = rusqlite::Connection::open(home.path().join("s.db")).unwrap();
    c.execute_batch("PRAGMA secure_delete=ON; CREATE TABLE n(id INTEGER PRIMARY KEY, name TEXT); CREATE INDEX i ON n(name);").unwrap();
    for i in 0..500 { c.execute("INSERT INTO n(name) VALUES (?1)", [format!("user/ERASED-{i}")]).unwrap(); }
    c.execute_batch("ANALYZE; DELETE FROM n;").unwrap();
    let n = |c: &rusqlite::Connection| c.query_row("SELECT count(*) FROM sqlite_stat4 WHERE instr(sample, CAST('ERASED' AS BLOB)) > 0", [], |r| r.get::<_, i64>(0)).map_err(|e| e.to_string());
    println!("samples with a deleted name, after the delete: {:?}", n(&c));
    c.execute_batch("PRAGMA optimize; ANALYZE").unwrap();
    println!("after another ANALYZE of the empty table: {:?}", n(&c));
    c.execute_batch("INSERT INTO n(name) VALUES('user/ERASED-x'); ANALYZE; DELETE FROM n; DROP TABLE n").unwrap();
    println!("after the table is dropped: {:?}", n(&c));
    let f = std::fs::read(home.path().join("s.db")).unwrap();
    println!("in the file: {}", f.windows(6).filter(|w| w == b"ERASED").count());
}
