//! Shared scene for the erasure tests: people with their own nodes, a device
//! added under a person (with the record it names held or not), and a
//! search for a marker on disk (SQLite) or in the tables (PostgreSQL).

#![allow(dead_code)]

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

pub struct Person {
    pub engine: Engine,
    pub pen: Pen,
    pub record: Vec<u8>,
    pub key: ciris_crypto::composite::CompositePublicKey,
}

pub async fn person(seed: u8, dsn: &str) -> Person {
    typed_person(seed, dsn, "user").await
}

/// [`person`], whose own record types it `identity_type`.
pub async fn typed_person(seed: u8, dsn: &str, identity_type: &str) -> Person {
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
    let rec: Draft = key_record_draft(&key, &[identity_type], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
        key,
    }
}

pub fn found_on_disk(root: &Path, marks: &[Vec<u8>]) -> Vec<(String, String)> {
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

/// `head`: the place the occurrence names as the person's record. `None`
/// names the person's own record; `Some(id)` names a row that may not be
/// held, so the person cannot be read from it.
pub async fn add_device_at(
    store: &Engine,
    p: &Person,
    dev: &Person,
    at_ms: u64,
    concluded: bool,
    head: Option<[u8; 32]>,
) {
    add_device_with(store, p, dev, at_ms, concluded, head, None).await;
}

/// [`add_device_at`] with the content keys the device states,
/// `(x25519, ml_kem_768)`.
pub async fn add_device_with(
    store: &Engine,
    p: &Person,
    dev: &Person,
    at_ms: u64,
    concluded: bool,
    head: Option<[u8; 32]>,
    keys: Option<(&[u8], &[u8])>,
) {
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
    let head = RowId(head.unwrap_or_else(|| RowId::of_statement(&p.record).unwrap().0));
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
            encryption_pubkeys: keys,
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

/// Where the marker is looked for.
pub enum Scan {
    /// Every file under a directory (SQLite).
    Disk(std::path::PathBuf),
    /// Every `bytea`, `text` and `jsonb` column of the author's other
    /// device and of the stranger's node (PostgreSQL).
    Tables(String, String),
}

impl Scan {
    /// Where the marker is held now, as text (files, or `table.column: rows`).
    pub async fn places(&self, mark: &[u8]) -> String {
        match self {
            Scan::Disk(root) => format!("{:?}", found_on_disk(root, &[mark.to_vec()])),
            #[cfg(feature = "postgres")]
            Scan::Tables(d, x) => format!(
                "device {:?}; stranger {:?}",
                table_places(d, mark).await,
                table_places(x, mark).await
            ),
            #[cfg(not(feature = "postgres"))]
            Scan::Tables(..) => unreachable!("tables are scanned only with postgres"),
        }
    }

    /// Rows holding the marker: (on the author's other device, on the
    /// stranger's node).
    pub async fn count(&self, mark: &[u8]) -> (usize, usize) {
        match self {
            Scan::Disk(root) => {
                let hits = found_on_disk(root, &[mark.to_vec()]);
                let on = |n: &str| hits.iter().filter(|(f, _)| f.contains(n)).count();
                (on("device.db"), on("other.db"))
            }
            #[cfg(feature = "postgres")]
            Scan::Tables(d, x) => (table_hits(d, mark).await, table_hits(x, mark).await),
            #[cfg(not(feature = "postgres"))]
            Scan::Tables(..) => unreachable!("tables are scanned only with postgres"),
        }
    }
}

#[cfg(feature = "postgres")]
pub async fn table_hits(dsn: &str, mark: &[u8]) -> usize {
    table_places(dsn, mark).await.iter().map(|(_, n)| n).sum()
}

/// Where the marker is held: (`schema.table.column`, rows), non-empty ones.
#[cfg(feature = "postgres")]
pub async fn table_places(dsn: &str, mark: &[u8]) -> Vec<(String, usize)> {
    let (c, conn) = tokio_postgres::connect(dsn, tokio_postgres::NoTls)
        .await
        .expect("connect to the node's database");
    tokio::spawn(conn);
    places_in(&c, mark).await
}

/// [`table_places`] of the database `c` is connected to.
#[cfg(feature = "postgres")]
pub async fn places_in(c: &tokio_postgres::Client, mark: &[u8]) -> Vec<(String, usize)> {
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
    let mut places: Vec<(String, usize)> = Vec::new();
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
        if n > 0 {
            places.push((format!("{sch}.{tab}.{col}"), n as usize));
        }
    }
    places
}

/// Founds a community by `by` and puts a chat row carrying `text` from
/// `author` in it. Returns (founding, chat, the group head).
pub async fn chat_in_room(
    founder: &Person,
    author: &Person,
    text: &str,
    nonce: u8,
) -> (
    Vec<u8>,
    Vec<u8>,
    [u8; 32],
    ciris_persist::ask::produce::FoundedRoom,
) {
    chat_in_room_citing(founder, author, text, nonce, &[]).await
}

/// [`chat_in_room`], the founding citing `cites`.
pub async fn chat_in_room_citing(
    founder: &Person,
    author: &Person,
    text: &str,
    nonce: u8,
    cites: &[[u8; 32]],
) -> (
    Vec<u8>,
    Vec<u8>,
    [u8; 32],
    ciris_persist::ask::produce::FoundedRoom,
) {
    let founders = vec![Founder {
        key: founder.pen.iss.clone(),
        role: None,
    }];
    let founded = found_room(
        &founder.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "erase scene",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &[nonce; 32],
            membership: None,
            cites,
            voice: None,
        },
    )
    .expect("found_room");
    let fa = founder
        .engine
        .sign_draft(&founded.draft)
        .await
        .expect("founder signs");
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
    let msg = Value::Map(vec![
        (Value::Text("n".into()), Value::Uint(1)),
        (Value::Text("text".into()), Value::Text(text.into())),
    ]);
    let chat_d = content_row(&author.pen, "chat:message:v1", &msg, &facts).expect("chat");
    let chat = author
        .engine
        .sign_blind_draft(&chat_d)
        .await
        .expect("author signs");
    (fa, chat, head, founded)
}

/// The author's withdrawal of `chat` in the room whose head is `head`.
pub async fn withdraw_chat(author: &Person, chat: &[u8], head: &[u8; 32]) -> Vec<u8> {
    let w = content_withdraw(
        &author.pen,
        &Retraction {
            target_statement: chat,
            head,
            voice: RoomVoice::Public,
            asserted_at_ms: 3000,
        },
    )
    .expect("withdraw draft");
    author.engine.sign_draft(&w).await.expect("author signs")
}

/// `n` databases of the test's own on `CIRIS_PERSIST_TEST_PG_URL`'s server:
/// (admin client, names, dsns). `None` when the URL is unset.
#[cfg(feature = "postgres")]
pub async fn pg_dbs(n: usize) -> Option<(tokio_postgres::Client, Vec<String>, Vec<String>)> {
    let base = std::env::var("CIRIS_PERSIST_TEST_PG_URL").ok()?;
    let (admin, conn) = tokio_postgres::connect(&base, tokio_postgres::NoTls)
        .await
        .expect("connect to the base test database");
    tokio::spawn(conn);
    let cut = base.rfind('/').expect("dsn has a database");
    let (mut names, mut dsns) = (Vec::new(), Vec::new());
    for _ in 0..n {
        let name = format!("ciris_erase_{}", uuid::Uuid::new_v4().simple());
        admin
            .batch_execute(&format!(r#"CREATE DATABASE "{name}""#))
            .await
            .expect("create");
        dsns.push(format!("{}/{name}", &base[..cut]));
        names.push(name);
    }
    Some((admin, names, dsns))
}

#[cfg(feature = "postgres")]
pub async fn drop_dbs(admin: &tokio_postgres::Client, names: Vec<String>) {
    for name in names {
        let _ = admin
            .batch_execute(&format!(r#"DROP DATABASE IF EXISTS "{name}" WITH (FORCE)"#))
            .await;
    }
}

/// A withdrawal of `chat` signed by `by` although `by` did not author it:
/// the producer refuses to write one, so the row is built from the author's
/// draft with its `author` and `iss` replaced by `by`'s, and signed by
/// `by`'s own key.
pub async fn withdraw_by_hand(
    by: &Person,
    author: &Person,
    chat: &[u8],
    head: &[u8; 32],
) -> Vec<u8> {
    withdraw_by_hand_as(by, &by.pen, author, chat, head).await
}

/// [`withdraw_by_hand`] signed by `by`'s key in the name of `pen`'s identity
/// (a person's second device).
pub async fn withdraw_by_hand_as(
    by: &Person,
    pen: &Pen,
    author: &Person,
    chat: &[u8],
    head: &[u8; 32],
) -> Vec<u8> {
    let d = content_withdraw(
        &author.pen,
        &Retraction {
            target_statement: chat,
            head,
            voice: RoomVoice::Public,
            asserted_at_ms: 3000,
        },
    )
    .expect("the author's withdraw draft");
    let Value::Map(mut m) = ciris_verify_core::cde::decode(&d.payload).expect("payload") else {
        panic!("payload is a map")
    };
    for (k, v) in m.iter_mut() {
        if k.as_text() == Some("author") {
            *v = Value::Text(pen.iss.clone());
        }
    }
    let protected = ciris_verify_core::cde::decode(&d.protected).expect("protected");
    let text = |v: Option<&Value>| v.and_then(Value::as_text).expect("text").to_owned();
    let claims = protected.get_int(15).expect("claims");
    let draft = ciris_persist::federation::edition2::emit::draft_row(
        &pen.kid,
        &pen.iss,
        &text(claims.get_int(2)),
        &text(protected.get_int(-70001)),
        &text(protected.get_int(-70002)),
        &Value::Map(m),
    )
    .expect("hand-built draft");
    by.engine.sign_draft(&draft).await.expect("by signs")
}

/// The pen a device signs with for its person: the device's key, the
/// person's identity.
pub fn pen_of(device: &Person, person: &Person) -> Pen {
    Pen {
        kid: device.pen.kid,
        iss: person.pen.iss.clone(),
    }
}

/// [`withdraw_chat`] by `signer`'s key in the name of `pen`'s identity: a
/// person's second device withdrawing what the person posted.
pub async fn withdraw_chat_as(signer: &Person, pen: &Pen, chat: &[u8], head: &[u8; 32]) -> Vec<u8> {
    let w = content_withdraw(
        pen,
        &Retraction {
            target_statement: chat,
            head,
            voice: RoomVoice::Public,
            asserted_at_ms: 3000,
        },
    )
    .expect("withdraw draft");
    signer.engine.sign_draft(&w).await.expect("device signs")
}

/// A chat row written by `signer`'s key in the name of `pen`'s identity.
pub async fn chat_as(
    signer: &Person,
    pen: &Pen,
    founded: &ciris_persist::ask::produce::FoundedRoom,
    head: &[u8; 32],
    text: &str,
) -> Vec<u8> {
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &founded.group,
        head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: 2100,
    };
    let msg = Value::Map(vec![
        (Value::Text("n".into()), Value::Uint(2)),
        (Value::Text("text".into()), Value::Text(text.into())),
    ]);
    let d = content_row(pen, "chat:message:v1", &msg, &facts).expect("chat");
    signer
        .engine
        .sign_blind_draft(&d)
        .await
        .expect("device signs")
}

/// What the two cuts answer for `row` now, under an empty set of device keys
/// (for the log of a red assertion; the cuts it asks may delete).
pub async fn cut_report(e: &Engine, row: &RowId) -> String {
    use ciris_persist::ask::own_copy::with_device_keys;
    let node = e.local_derived_key_id().await.expect("node key");
    let at = chrono::Utc::now();
    let none = || Some(std::collections::BTreeSet::new());
    if let Some(b) = e.sqlite_backend() {
        let d = with_device_keys(
            none(),
            ciris_persist::ask::disclosures::cut_if_withdrawn(b.as_ref(), row, &node, at),
        )
        .await;
        let f = with_device_keys(
            none(),
            ciris_persist::ask::blobs::cut_if_withdrawn(b.as_ref(), row, &node),
        )
        .await;
        return format!("disclosures: {d:?}; bytes: {f:?}");
    }
    #[cfg(feature = "postgres")]
    if let Some(b) = e.postgres_backend() {
        let d = with_device_keys(
            none(),
            ciris_persist::ask::disclosures::cut_if_withdrawn(b.as_ref(), row, &node, at),
        )
        .await;
        let f = with_device_keys(
            none(),
            ciris_persist::ask::blobs::cut_if_withdrawn(b.as_ref(), row, &node),
        )
        .await;
        return format!("disclosures: {d:?}; bytes: {f:?}");
    }
    "no backend".into()
}
