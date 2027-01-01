//! v63.4.1 -- a full store of 63.3 opens: in pieces, going on after a kill, and
//! with no folder for temporary files.
//!
//! The store is put back as V315 left it, its rows without an address. The
//! number of rows is `CIRIS_OLD_STORE_ROWS` (1,100 by default) and its folder
//! `CIRIS_OLD_STORE_DIR` (a temporary one by default), so the same case runs at
//! the size of a phone's store under a read-only root:
//! `bwrap --ro-bind / / --dev /dev --proc /proc --bind DIR DIR --chdir / ...`.

use std::path::Path;
use std::sync::Arc;

use ciris_keyring::MlDsa65SoftwareSigner;
use ed25519_dalek::SigningKey;
use rusqlite::Connection;

use crate::federation::edition2::emit::key_record_draft;
use crate::federation::edition2::index_reads::{fill_addresses_sqlite, ADDRESS_BATCH};
use crate::federation::edition2::produce::composite_public_key;
use crate::signing::LocalSigner;
use crate::store::Backend as _;
use crate::Engine;

fn one(c: &Connection, sql: &str) -> i64 {
    c.query_row(sql, [], |r| r.get(0)).expect(sql)
}

const NO_ADDRESS: &str = "SELECT COUNT(*) FROM ceg_statements WHERE address IS NULL";
const VERSION: &str = "SELECT MAX(version) FROM refinery_schema_history";
const CHANGES: &str = "SELECT seq FROM ceg_generation";

/// A store of `rows` key records as V315 left it.
async fn old_store(path: &Path, rows: i64) {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[0x41; 32], "old-store").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x41; 32]),
        "old-store".into(),
        Some(Arc::new(mldsa)),
        Some("old-store".into()),
    ));
    let dsn = format!("sqlite:///{}", path.display());
    let e = Engine::with_signer_pre_genesis(signer.clone(), &dsn)
        .await
        .expect("engine");
    let key = composite_public_key(&signer).await.expect("key");
    let draft = key_record_draft(&key, &["user"], 0, None, None).expect("draft");
    let st = e.sign_draft(&draft).await.expect("sign");
    e.put_edition2_statement(&st, None).await.expect("held");
    drop(e);
    let c = Connection::open(path).expect("open");
    let cols: Vec<String> = c
        .prepare("SELECT name FROM pragma_table_info('ceg_statements')")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let pick: Vec<&str> = cols
        .iter()
        .map(|n| match n.as_str() {
            "statement_id" | "row_id" => "randomblob(32)",
            other => other,
        })
        .collect();
    c.execute_batch("BEGIN").unwrap();
    c.execute(
        &format!(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1) \
             INSERT INTO ceg_statements ({}) SELECT {} FROM n, \
             (SELECT * FROM ceg_statements WHERE family = 'key:record' LIMIT 1)",
            cols.join(", "),
            pick.join(", ")
        ),
        [rows - 1],
    )
    .expect("copies");
    c.execute_batch(
        "UPDATE ceg_statements SET address = NULL; \
         DROP INDEX federation_dag_chunks_by_stream; \
         DROP TABLE local_agent_records; DROP TABLE local_agent_record_views; \
         DROP TABLE local_agent_record_origins; DROP TABLE local_agent_record_feed; \
         DROP INDEX ceg_statements_typ; DROP TABLE local_voice_proofs; DROP TABLE ceg_room_rows; \
         DROP TABLE local_blob_received; \
         DELETE FROM refinery_schema_history WHERE version >= 316; COMMIT;",
    )
    .expect("back to V315");
    assert_eq!(
        one(&c, VERSION),
        315,
        "a migration after V320 undoes itself here"
    );
}

async fn body() {
    let rows: i64 = std::env::var("CIRIS_OLD_STORE_ROWS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1_100);
    let (home, dir) = match std::env::var_os("CIRIS_OLD_STORE_DIR") {
        Some(d) => (None, std::path::PathBuf::from(d)),
        None => {
            let t = tempfile::tempdir().expect("tempdir");
            let p = t.path().to_path_buf();
            (Some(t), p)
        }
    };
    let path = dir.join("old.db");
    if !path.exists() {
        Box::pin(old_store(&path, rows)).await;
    }
    if std::env::var_os("CIRIS_OLD_STORE_ONLY_MAKE").is_some() {
        return;
    }

    // Killed after one batch: that batch stays, and the version does not move.
    let mut c = Connection::open(&path).expect("open");
    let (before, seq) = (one(&c, NO_ADDRESS), one(&c, CHANGES));
    assert!(before > ADDRESS_BATCH, "rows wait for their address");
    if home.is_some() {
        assert_eq!(before, rows, "every row of a fresh store of this case");
    }
    crate::store::sqlite_temp::use_a_temporary_directory(&c);
    assert_eq!(
        fill_addresses_sqlite(&mut c, Some(1)).expect("one batch"),
        ADDRESS_BATCH as u64
    );
    assert_eq!(one(&c, NO_ADDRESS), before - ADDRESS_BATCH);
    assert_eq!(one(&c, VERSION), 315);
    drop(c);

    // The next open goes on from there.
    let t = std::time::Instant::now();
    let b = crate::store::SqliteBackend::open(path.to_string_lossy().as_ref())
        .await
        .expect("open");
    b.run_migrations().await.expect("the upgrade ends");
    eprintln!("the open took {:?} for {rows} rows", t.elapsed());
    drop(b);
    let c = Connection::open(&path).expect("open");
    assert!(one(&c, VERSION) >= 320);
    assert_eq!(
        one(&c, NO_ADDRESS),
        0,
        "every row has one, or the word for none"
    );
    assert_eq!(
        one(&c, CHANGES) - seq,
        before,
        "each row is written once: V316 finds none to mark"
    );
    assert_eq!(
        one(&c, "SELECT COUNT(*) FROM ceg_statements WHERE index_v <> 1"),
        0
    );
    drop(home);
}

#[test]
#[cfg_attr(
    feature = "ceg-under-test",
    ignore = "it asks SQLite itself, its tables or its plans (#1389)"
)]
fn a_full_older_store_opens_in_pieces_and_after_a_kill() {
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(body());
        })
        .unwrap()
        .join()
        .unwrap();
}
