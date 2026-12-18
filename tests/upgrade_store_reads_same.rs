//! A store written by an earlier release opens under this one and reads the
//! same. `UPGRADE_STORES` names a directory of store directories, each with
//! the `store.db` files an earlier release wrote and, beside them,
//! `expected.txt`: the answers that release gave (this test's own lines).
//! Each store is copied to a temporary directory and opened (the migrations
//! run on the copy), every answer is written, and the lines are compared with
//! `expected.txt`. Without `expected.txt` the lines are printed, to be
//! recorded from the earlier release. With `UPGRADE_STORES` unset the test
//! does nothing. No store is committed: the stores are the host's.
#![cfg(feature = "sqlite")]
use ciris_persist::ask::{rows, seats};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::store::sqlite::SqliteBackend;
use std::collections::BTreeSet;
use std::io::Write;

#[tokio::test(flavor = "multi_thread")]
async fn a_store_of_the_earlier_release_reads_the_same() {
    let Ok(src) = std::env::var("UPGRADE_STORES") else {
        eprintln!("skipped: UPGRADE_STORES unset");
        return;
    };
    let src = std::path::PathBuf::from(src);
    let mut dirs: Vec<_> = std::fs::read_dir(&src)
        .unwrap()
        .map(|d| d.unwrap().path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    assert!(!dirs.is_empty(), "UPGRADE_STORES holds no store");
    for d in dirs {
        let mut out: Vec<u8> = Vec::new();
        let name = d.file_name().unwrap().to_string_lossy().to_string();
        let tmp = tempfile::tempdir().unwrap();
        for f in std::fs::read_dir(&d).unwrap() {
            let f = f.unwrap().path();
            if f.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("store.db")
            {
                std::fs::copy(&f, tmp.path().join(f.file_name().unwrap())).unwrap();
            }
        }
        let b = SqliteBackend::open(tmp.path().join("store.db").to_string_lossy().to_string())
            .await
            .unwrap();
        let mut ids: Vec<RowId> = Vec::new();
        {
            let c = rusqlite::Connection::open(tmp.path().join("store.db")).unwrap();
            let mut q = c
                .prepare("SELECT DISTINCT row_id FROM ceg_statements WHERE row_type IS NOT NULL ORDER BY 1")
                .unwrap();
            let mut r = q.query([]).unwrap();
            while let Some(x) = r.next().unwrap() {
                let v: Vec<u8> = x.get(0).unwrap();
                ids.push(RowId(v.try_into().unwrap()));
            }
        }
        let mut keys: BTreeSet<String> = BTreeSet::new();
        let mut groups: BTreeSet<String> = BTreeSet::new();
        for id in &ids {
            let l = rows::load_row(&b, id).await;
            if let Ok(rows::Loaded::Row(r)) = &l {
                keys.insert(r.sub.clone());
                keys.insert(r.signer.clone());
                keys.extend(r.author.clone());
                if let Some(g) = r
                    .payload
                    .as_ref()
                    .and_then(|p| p.get_text("group"))
                    .and_then(|v| v.as_text())
                {
                    groups.insert(g.to_owned());
                }
            }
            writeln!(
                out,
                "{name} | row {id:?} | {}",
                match &l {
                    Ok(rows::Loaded::Row(r)) => format!("{} {}", r.row_type, r.family),
                    Ok(_) => "not a presented row".into(),
                    Err(e) => format!("error {e:?}"),
                }
            )
            .unwrap();
            writeln!(
                out,
                "{name} | row {id:?} concluded | {:?}",
                seats::row_concluded(&b, id).await
            )
            .unwrap();
        }
        for k in keys.iter().filter(|k| k.starts_with("urn:")) {
            writeln!(
                out,
                "{name} | person_of_key {k} | {:?}",
                seats::person_of_key(&b, k, ciris_persist::ask::seats::Reader::Everyone).await
            )
            .unwrap();
            writeln!(
                out,
                "{name} | person_keys {k} | {:?}",
                seats::person_keys(&b, k).await
            )
            .unwrap();
            writeln!(
                out,
                "{name} | linked_keys {k} | {:?}",
                seats::linked_keys_of(&b, k).await
            )
            .unwrap();
            writeln!(
                out,
                "{name} | devices_of {k} | {:?}",
                seats::devices_of(&b, k, false, ciris_persist::ask::seats::Reader::Everyone).await
            )
            .unwrap();
            writeln!(
                out,
                "{name} | devices_ever {k} | {:?}",
                seats::devices_of(&b, k, true, ciris_persist::ask::seats::Reader::Everyone).await
            )
            .unwrap();
            writeln!(
                out,
                "{name} | key_ends {k} | {:?}",
                seats::key_ends_of(&b, k).await
            )
            .unwrap();
            writeln!(
                out,
                "{name} | owner_of {k} | {:?}",
                ciris_persist::ask::accord_root::owner_of(
                    &b,
                    k,
                    ciris_persist::ask::seats::Reader::Everyone
                )
                .await
            )
            .unwrap();
        }
        for g in &groups {
            let gid = seats::group_id32(g).unwrap();
            writeln!(
                out,
                "{name} | group_view {g} | {:?}",
                seats::group_view(&b, &gid).await
            )
            .unwrap();
            writeln!(
                out,
                "{name} | wrap_set {g} | {:?}",
                seats::wrap_set(&b, &gid).await
            )
            .unwrap();
            writeln!(
                out,
                "{name} | heads {g} | {:?}",
                seats::roster_heads(&b, &gid).await
            )
            .unwrap();
            writeln!(
                out,
                "{name} | removals {g} | {:?}",
                seats::room_removals(&b, &gid).await
            )
            .unwrap();
        }
        writeln!(
            out,
            "{name} | rows {} keys {} groups {}",
            ids.len(),
            keys.len(),
            groups.len()
        )
        .unwrap();
        let got = String::from_utf8(out).unwrap();
        match std::fs::read_to_string(d.join("expected.txt")) {
            Ok(want) => assert_eq!(
                got, want,
                "{name}: the store reads as the earlier release read it"
            ),
            Err(_) => print!("{got}"),
        }
    }
}
