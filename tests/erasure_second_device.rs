//! A withdrawal of a row by its author: another device of the author keeps
//! its copy, a stranger's node cuts it (SQLite and PostgreSQL).
//!
//! SQLite is checked by scanning the database files. PostgreSQL keeps a
//! deleted row in its files until the next VACUUM, so the PostgreSQL leg
//! checks what can still be read from the tables: every `bytea`, `text`
//! and `jsonb` column is searched for the marker, not the files.

#![cfg(any(feature = "sqlite", feature = "postgres"))]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    content_row, content_withdraw, found_room, further_voice, key_record, occurrence, BindingScope,
    ContentFacts, Founder, Founding, GroupKind, KeyRecord, Occurrence, OccurrenceKind, Pen,
    Retraction, RoomVoice,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;
use std::path::Path;
use std::sync::Arc;

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
    key: ciris_crypto::composite::CompositePublicKey,
}

async fn person(seed: u8, dsn: &str) -> Person {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "kept-row").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("kept-row-{seed}"),
        Some(Arc::new(mldsa)),
        Some("kept-row".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = ciris_persist::federation::edition2::produce::composite_public_key(&signer)
        .await
        .expect("key");
    let rec: Draft = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
        key,
    }
}

fn found_on_disk(root: &Path, marks: &[Vec<u8>]) -> Vec<(String, String)> {
    let mut hits = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let Ok(bytes) = std::fs::read(&p) else {
                continue;
            };
            for m in marks {
                if bytes.windows(m.len()).any(|w| w == m.as_slice()) {
                    hits.push((
                        p.display().to_string(),
                        String::from_utf8_lossy(m).into_owned(),
                    ));
                }
            }
        }
    }
    hits
}

async fn add_device(store: &Engine, p: &Person, dev: &Person, at_ms: u64, concluded: bool) {
    let rec = key_record(&KeyRecord {
        key: &dev.key,
        identity_types: &["user"],
        // Before the occurrence that binds it (`at_ms`, 600 in every case):
        // a key speaks from its record's instant.
        asserted_at_ms: 550,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&p.pen.iss),
    })
    .expect("device record draft");
    let dev_record = dev.engine.sign_draft(&rec).await.expect("device signs");
    if concluded {
        store
            .put_edition2_statement(&dev_record, None)
            .await
            .expect("device record");
    }
    let head = RowId::of_statement(&p.record).unwrap();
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
    .expect("device add");
    let by_p = p.engine.sign_draft(&occ).await.expect("person signs");
    let by_d = dev
        .engine
        .sign_draft(&further_voice(&by_p, &dev.pen).expect("voice"))
        .await
        .expect("device signs");
    for st in [&by_p, &by_d] {
        store
            .put_edition2_statement(st, None)
            .await
            .expect("device add held");
    }
}

/// A withdrawal of a row by its author: a node that is another device of the
/// author keeps its copy (the person's own); a node that is no device of the
/// author cuts it.
#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_device_of_the_author_keeps_its_copy() {
    let home = tempfile::tempdir().expect("home");
    let dsn_d = format!("sqlite:///{}", home.path().join("device.db").display());
    let dsn_x = format!("sqlite:///{}", home.path().join("other.db").display());
    let signers = tempfile::tempdir().expect("signers");
    let sdsn = format!("sqlite:///{}", signers.path().join("s.db").display());
    let dsn_n = format!("sqlite:///{}", home.path().join("owned.db").display());
    body(
        &dsn_d,
        &dsn_x,
        &dsn_n,
        &sdsn,
        Scan::Disk(home.path().to_path_buf()),
    )
    .await;
}

/// The same rule on PostgreSQL, read from the tables.
#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_device_of_the_author_keeps_its_copy_on_postgres() {
    let Some(base) = std::env::var("CIRIS_PERSIST_TEST_PG_URL").ok() else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let (admin, conn) = tokio_postgres::connect(&base, tokio_postgres::NoTls)
        .await
        .expect("connect to the base test database");
    tokio::spawn(conn);
    let cut = base.rfind('/').expect("dsn has a database");
    let mut names = Vec::new();
    let mut dsns = Vec::new();
    for _ in 0..4 {
        let name = format!("ciris_secdev_{}", uuid::Uuid::new_v4().simple());
        admin
            .batch_execute(&format!(r#"CREATE DATABASE "{name}""#))
            .await
            .expect("create");
        dsns.push(format!("{}/{name}", &base[..cut]));
        names.push(name);
    }
    let outcome = tokio::task::LocalSet::new()
        .run_until({
            let d = dsns.clone();
            async move {
                tokio::task::spawn_local(async move {
                    body(
                        &d[0],
                        &d[1],
                        &d[2],
                        &d[3],
                        Scan::Tables(d[0].clone(), d[1].clone(), d[2].clone()),
                    )
                    .await
                })
                .await
            }
        })
        .await;
    for name in names {
        let _ = admin
            .batch_execute(&format!(r#"DROP DATABASE IF EXISTS "{name}" WITH (FORCE)"#))
            .await;
    }
    outcome.expect("the postgres leg ran");
}

/// Where the marker is looked for.
enum Scan {
    /// Every file under a directory (SQLite).
    Disk(std::path::PathBuf),
    /// Every `bytea`, `text` and `jsonb` column of the author's other
    /// device, the stranger's node and the node the author owns
    /// (PostgreSQL).
    Tables(String, String, String),
}

impl Scan {
    /// Rows holding the marker: (on the author's other device, on the
    /// stranger's node, on the node the author owns).
    async fn count(&self, mark: &[u8]) -> (usize, usize, usize) {
        match self {
            Scan::Disk(root) => {
                let hits = found_on_disk(root, &[mark.to_vec()]);
                let on = |n: &str| hits.iter().filter(|(f, _)| f.contains(n)).count();
                (on("device.db"), on("other.db"), on("owned.db"))
            }
            #[cfg(feature = "postgres")]
            Scan::Tables(d, x, n) => (
                table_hits(d, mark).await,
                table_hits(x, mark).await,
                table_hits(n, mark).await,
            ),
            #[cfg(not(feature = "postgres"))]
            Scan::Tables(..) => unreachable!("tables are scanned only with postgres"),
        }
    }
}

#[cfg(feature = "postgres")]
async fn table_hits(dsn: &str, mark: &[u8]) -> usize {
    let (c, conn) = tokio_postgres::connect(dsn, tokio_postgres::NoTls)
        .await
        .expect("connect to the node's database");
    tokio::spawn(conn);
    let cols = c
        .query(
            "SELECT table_schema, table_name, column_name, data_type \
             FROM information_schema.columns \
             WHERE table_schema NOT IN ('pg_catalog','information_schema') \
               AND data_type IN ('bytea','text','jsonb') \
               AND table_name IN (SELECT table_name FROM information_schema.tables \
                                  WHERE table_type = 'BASE TABLE')",
            &[],
        )
        .await
        .expect("list the columns");
    assert!(!cols.is_empty(), "the column listing finds the tables");
    let mut total = 0usize;
    for r in cols {
        let (sch, tab, col, ty): (String, String, String, String) =
            (r.get(0), r.get(1), r.get(2), r.get(3));
        let q = match ty.as_str() {
            "bytea" => format!(
                r#"SELECT count(*) FROM "{sch}"."{tab}" WHERE position($1::bytea in "{col}") > 0"#
            ),
            "jsonb" => format!(
                r#"SELECT count(*) FROM "{sch}"."{tab}" WHERE position(convert_to($1::text,'UTF8') in convert_to("{col}"::text,'UTF8')) > 0"#
            ),
            _ => format!(
                r#"SELECT count(*) FROM "{sch}"."{tab}" WHERE position($1::text in "{col}") > 0"#
            ),
        };
        let n: i64 = if ty == "bytea" {
            c.query_one(&q, &[&mark]).await
        } else {
            let t = String::from_utf8_lossy(mark).into_owned();
            c.query_one(&q, &[&t]).await
        }
        .unwrap_or_else(|e| panic!("search {sch}.{tab}.{col}: {e}"))
        .get(0);
        total += n as usize;
    }
    total
}

async fn body(dsn_d: &str, dsn_x: &str, dsn_n: &str, sdsn: &str, scan: Scan) -> String {
    let (dsn_d, dsn_x, dsn_n, sdsn) = (
        dsn_d.to_string(),
        dsn_x.to_string(),
        dsn_n.to_string(),
        sdsn.to_string(),
    );
    let a = person(0xD1, &sdsn).await;
    let d = person(0xD2, &dsn_d).await;
    let x = person(0xD3, &dsn_x).await;
    let n = person(0xD4, &dsn_n).await;
    // Every engine runs under its own key; the device holds a key of the
    // author's device list, the stranger and the owned home server none.
    d.engine
        .set_local_device_keys([d.pen.iss.clone()].into_iter().collect());
    x.engine.set_local_device_keys(Default::default());
    n.engine.set_local_device_keys(Default::default());
    // The device proves the author's signature: it holds the author's own
    // record before its own record and the occurrence.
    d.engine
        .put_edition2_statement(&a.record, None)
        .await
        .expect("the author's record on the device");
    add_device(&d.engine, &a, &d, 600, true).await;
    // A node the author owns: an owner binding at self, signed by both.
    n.engine
        .put_edition2_statement(&a.record, None)
        .await
        .expect("the author's record on the owned node");
    let bd = ciris_persist::ask::produce::owner_binding(
        &a.pen,
        &n.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::SelfScope,
        500,
    )
    .expect("owner binding");
    let by_a = a.engine.sign_draft(&bd).await.expect("author signs");
    let by_n = n
        .engine
        .sign_draft(&further_voice(&by_a, &n.pen).expect("voice"))
        .await
        .expect("node signs");
    for (st, step) in [
        (&n.record, "node record"),
        (&by_a, "binding by the author"),
        (&by_n, "binding by the node"),
    ] {
        n.engine
            .put_edition2_statement(st, None)
            .await
            .unwrap_or_else(|e| panic!("owned node: {step}: {e:?}"));
    }
    x.engine
        .put_edition2_statement(&a.record, None)
        .await
        .expect("a's record");
    let founders = vec![Founder {
        key: a.pen.iss.clone(),
        role: None,
    }];
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "second device",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &[5; 32],
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fa = a.engine.sign_draft(&founded.draft).await.expect("a signs");
    let head = RowId::of_statement(&fa).unwrap().0;
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &founded.group,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: 2000,
    };
    let mark = b"SECOND-DEVICE-MARK".to_vec();
    let msg = Value::Map(vec![
        (Value::Text("n".into()), Value::Uint(1)),
        (
            Value::Text("text".into()),
            Value::Text(String::from_utf8(mark.clone()).unwrap()),
        ),
    ]);
    let chat_d = content_row(&a.pen, "chat:message:v1", &msg, &facts).expect("chat");
    let chat = a.engine.sign_blind_draft(&chat_d).await.expect("signs");
    let w = content_withdraw(
        &a.pen,
        &Retraction {
            target_statement: &chat,
            head: &head,
            voice: RoomVoice::Public,
            asserted_at_ms: 3000,
        },
    )
    .expect("withdraw draft");
    let w = a.engine.sign_draft(&w).await.expect("signs");
    for node in [&d.engine, &x.engine, &n.engine] {
        node.put_edition2_statement(&fa, None)
            .await
            .expect("founding");
        node.put_edition2_statement(&chat, None)
            .await
            .expect("chat");
    }
    let before = scan.count(&mark).await;
    assert!(
        before.0 > 0 && before.1 > 0 && before.2 > 0,
        "the scan finds the text on every node before the withdrawal: {before:?}"
    );
    for node in [&d.engine, &x.engine, &n.engine] {
        node.put_edition2_statement(&w, None)
            .await
            .expect("withdrawal");
    }
    let (on_device, on_stranger, on_owned) = scan.count(&mark).await;
    // Printed, not asserted: the rule for a node the author owns is the
    // Kernel's and the Constitution's to state.
    let line = {
        let key = n.pen.iss.clone();
        let who = ciris_persist::ask::seats::person_of_key(
            n.engine.federation_directory().as_ref(),
            &key,
        )
        .await;
        format!(
            "OWNED NODE: text on the owned node after the author's withdrawal: {on_owned} \
             (0 = gone, >0 = kept); node = {}; owner (the author) = {}; person_of_key(node) = {who:?}",
            n.pen.iss, a.pen.iss
        )
    };
    println!("{line}");
    assert!(
        on_device > 0,
        "the author's other device keeps its copy: {on_device}"
    );
    assert_eq!(
        on_stranger, 0,
        "a node that is no device of the author cuts its copy"
    );
    // The author's own server deletes what the author deletes: the owner
    // binding is not read as "the same person" there, so the node cuts.
    assert_eq!(
        on_owned, 0,
        "a node the author owns cuts its copy on the author's withdrawal: {line}"
    );
    line
}

/// Fails on purpose (probe it with `-f expect=fail`) so the names of the
/// node, its owner and `person_of_key(node)` show in the log.
#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zz_show_the_owned_node_names() {
    let home = tempfile::tempdir().expect("home");
    let signers = tempfile::tempdir().expect("signers");
    let f = |d: &std::path::Path, n: &str| format!("sqlite:///{}", d.join(n).display());
    let line = body(
        &f(home.path(), "device.db"),
        &f(home.path(), "other.db"),
        &f(home.path(), "owned.db"),
        &f(signers.path(), "s.db"),
        Scan::Disk(home.path().to_path_buf()),
    )
    .await;
    panic!("{line}");
}
