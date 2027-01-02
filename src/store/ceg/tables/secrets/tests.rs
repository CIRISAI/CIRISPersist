//! What needs the inside of the crate: the seal of the platform that is played here, the records as they are, the power that
//! goes at every step. The scenes over the trait are in `tests/tables_secrets.rs`.
//!
//! What SQLite's service left and said is kept in `tests/answers/secrets/<name>.gz` ([`of_sqlite`]), so that it is compared with also when
//! that service is gone. What goes with it has the word `AT-THE-CUT`.
//!
//! **Nothing in those files is real:** five of them have sealed texts, salts and HMACs, for the test is that these open, and every text in
//! them is made up and every key and seed is a constant of these tests.
#[path = "../../../../../tests/common/answers.rs"]
mod answers;

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;

use ceg_store::sim::{Rng, SimFiles};
use ciris_keyring::SecureBlobStorage as _;
use rusqlite::types::ValueRef; // AT-THE-CUT

use super::super::{Cell, ALL, MEANWHILE};
use super::*;
use crate::secrets::hardware::test_doubles::{set_platform, FakeHardwareStorage};
use crate::secrets::hardware::SECRETS_SEED_KEY_ID as SEED;
use crate::secrets::key_cache::software_keys_remove;
use crate::secrets::restart_tests::{Platform, ONE};
use crate::secrets::sqlite::SqliteSecretsBackend; // AT-THE-CUT
use crate::store::sqlite::SqliteBackend;
use crate::store::Backend as _;

fn me() -> String {
    "me".to_owned()
}

// AT-THE-CUT
async fn sqlite() -> (SqliteBackend, SqliteSecretsBackend) {
    let store = SqliteBackend::open_in_memory().await.expect("a store");
    store.run_migrations().await.expect("migrated");
    let secrets = SqliteSecretsBackend::new(store.conn_handle());
    (store, secrets)
}

const TABLES: [&Table; 4] = [&SECRETS, &LOOKS, &KEYS, &FILTER];

/// The rows of a table of SQLite, as they are. AT-THE-CUT
fn rows_of(store: &SqliteBackend, table: &Table) -> Vec<Row> {
    let conn = store.conn_handle();
    let conn = conn.lock();
    // the order of storing is kept of the secrets alone
    let what = match table.name == SECRETS.name {
        true => "rowid, *",
        false => "*",
    };
    let mut all = conn
        .prepare(&format!("SELECT {what} FROM {} ORDER BY rowid", table.name))
        .expect("the table");
    let columns: Vec<String> = all.column_names().map(str::to_owned).collect();
    let rows = all.query_map([], |from| {
        let mut row = Row::default();
        for (n, column) in columns.iter().enumerate() {
            let cell = match from.get_ref(n)? {
                ValueRef::Null => None,
                ValueRef::Integer(n) => Some(Cell::Int(n)),
                ValueRef::Real(r) => Some(Cell::Real(r.to_bits())),
                ValueRef::Text(t) => Some(Cell::Text(String::from_utf8(t.to_vec()).unwrap())),
                ValueRef::Blob(b) => Some(Cell::Bytes(b.to_vec())),
            };
            row.set(column, cell);
        }
        Ok(row)
    });
    let mut found = vec![];
    for row in rows.expect("the rows") {
        found.push(row.expect("a row"));
    }
    found
}

async fn put(ceg: &CegBackend, table: &'static Table, rows: Vec<Row>) {
    let done: Result<(), SecretsError> = ceg
        .statements("a_move", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let mut batch = Batch::default();
            for row in &rows {
                table.put(store, &mut batch, row)?;
            }
            Ok(batch.write(store)?)
        })
        .await;
    done.expect("put");
}

async fn held(ceg: &CegBackend, table: &'static Table) -> Vec<Row> {
    let rows: Result<Vec<Row>, SecretsError> = ceg
        .store("a_look", move |store| {
            let mut rows = vec![];
            table.each(store, &[], &mut |row| {
                rows.push(row);
                Ok(true)
            })?;
            Ok(rows)
        })
        .await;
    rows.expect("the records")
}

/// What SQLite's service said or left, from its file. `now` is what it says in this run, and only a run with
/// `CIRIS_PERSIST_WRITE_ANSWERS=1` writes the file from it.
fn of_sqlite<T: serde::Serialize + serde::de::DeserializeOwned>(name: &str, now: &T) -> T {
    use std::io::{Read as _, Write as _};
    let path = answers::folder("secrets").join(format!("{name}.gz"));
    if answers::recording() {
        std::fs::create_dir_all(path.parent().expect("a folder")).expect("the folder");
        let mut to = flate2::write::GzEncoder::new(vec![], flate2::Compression::best());
        let text = serde_json::to_vec(now).expect("JSON");
        to.write_all(&text).expect("packed");
        std::fs::write(&path, to.finish().expect("packed")).expect("written");
    }
    let file = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut text = String::new();
    let mut from = flate2::read::GzDecoder::new(&file[..]);
    from.read_to_string(&mut text).expect("unpacked");
    serde_json::from_str(&text).expect("what was written")
}

/// **A store as SQLite's service left it.** Its rows have the sealed texts, the salts and the HMACs, for the test is that they open. They
/// matter to nobody: the texts are made up, the n-th software key is 32 times the byte n, and a seed is [`SEEDS`].
#[derive(serde::Serialize, serde::Deserialize)]
struct Left {
    rows: BTreeMap<String, Vec<Row>>,
    /// What the service said of it, each test its own.
    said: serde_json::Value,
}

const SEEDS: [[u8; 32]; 2] = [[3; 32], [7; 32]];

impl Left {
    // AT-THE-CUT
    fn new(store: &SqliteBackend) -> Self {
        let rows = TABLES.map(|table| (table.name.to_owned(), rows_of(store, table)));
        let (rows, said) = (rows.into(), serde_json::Value::Null);
        Self { rows, said }
    }

    fn of(&self, table: &Table) -> Vec<Row> {
        self.rows[table.name].clone()
    }

    /// The process has the software keys.
    fn gives_its_keys(&self) {
        for (n, key) in self.of(&KEYS).iter().enumerate() {
            if text_of(key, "key_kind") != hardware::KIND {
                let (key, bytes) = (text_of(key, "key_ref"), vec![n as u8 + 1; 32]);
                software_keys_put(key.to_owned(), bytes).expect("put");
            }
        }
    }
}

/// All that is read of a store, and what each secret says, as JSON. Without how often a pattern was met since yesterday: of the rows in a file that is
/// another number on the day after.
async fn told(s: &impl SecretsService) -> serde_json::Value {
    let mut all = serde_json::json!([
        s.list_stored_secrets(99, Default::default())
            .await
            .expect("a list"),
        s.get_access_logs(None, 999).await.expect("the looks"),
        s.get_service_stats().await.expect("the statistics"),
        s.get_filter_config().await.expect("a filter"),
        s.is_healthy().await.expect("an answer"),
    ]);
    all[2]["filter_matches_today"] = serde_json::Value::Null;
    for uuid in uuids(s).await {
        let recalled = s.recall_secret(&uuid, "why".into(), me(), true).await;
        let recalled = serde_json::to_value(recalled.expect("recalled")).expect("JSON");
        all.as_array_mut().expect("a list").push(recalled);
    }
    all
}

/// Four secrets, all under the second of two software keys.
async fn left_under_software_keys() -> Left {
    // AT-THE-CUT
    let (store, secrets) = sqlite().await;
    let key = |n: u8| secrets.rotate_master_key(Some(vec![n; 32]), me());
    key(1).await.expect("a key");
    some(&secrets).await;
    let done = secrets
        .reencrypt_all(key(2).await.expect("a key"), me())
        .await;
    assert!(done.expect("changed").success);
    let mut left = Left::new(&store);
    left.said = told(&secrets).await; // AT-THE-CUT, to here
    let left = of_sqlite("under_software_keys", &left);
    left.gives_its_keys();
    left
}

/// A store with the rows of this one. AT-THE-CUT
async fn moved(from: &SqliteBackend) -> CegBackend {
    with_rows(&Left::new(from)).await
}

/// A store with these rows.
async fn with_rows(left: &Left) -> CegBackend {
    let ceg = CegBackend::open_in_memory().await.expect("a store");
    for table in TABLES {
        assert!(ALL.iter().any(|t| t.name == table.name), "{}", table.name);
        let rows = left.of(table);
        assert!(!rows.is_empty(), "{} has nothing to move", table.name);
        put(&ceg, table, rows.clone()).await;
        let now = held(&ceg, table).await;
        assert_eq!(now.len(), rows.len());
        assert!(rows.iter().all(|row| now.contains(row)), "{}", table.name);
    }
    ceg
}

async fn uuids(s: &impl SecretsService) -> Vec<String> {
    let all = s.list_stored_secrets(999, Default::default()).await;
    all.expect("a list").into_iter().map(|r| r.uuid).collect()
}

/// Everything that is read of a store, and what each secret says.
async fn all_of(s: &impl SecretsService) -> Vec<String> {
    let mut all = vec![
        format!("{:?}", s.list_stored_secrets(99, Default::default()).await),
        format!("{:?}", s.get_access_logs(None, 999).await),
        format!("{:?}", s.get_service_stats().await),
        format!("{:?}", s.get_filter_config().await),
        format!("{:?}", s.is_healthy().await),
    ];
    for uuid in uuids(s).await {
        let recalled = s.recall_secret(&uuid, "why".into(), me(), true).await;
        all.push(format!("{:?}", recalled.map_err(|e| e.to_string())));
    }
    all
}

/// What the secrets say, those that open.
async fn texts(s: &impl SecretsService) -> BTreeSet<String> {
    let mut texts = BTreeSet::new();
    for uuid in uuids(s).await {
        let recalled = s.recall_secret(&uuid, "why".into(), me(), true).await;
        texts.extend(recalled.ok().flatten().and_then(|r| r.value));
    }
    texts
}

fn set_of(texts: &[&str]) -> BTreeSet<String> {
    texts.iter().map(|t| (*t).to_owned()).collect()
}

fn detected(uuid: &str, value: &str) -> DetectedSecret {
    DetectedSecret {
        secret_uuid: uuid.into(),
        value: value.into(),
        description: "what it is".into(),
        sensitivity: Sensitivity::High,
        detected_pattern: "regex:one".into(),
        context_hint: Some("where it was".into()),
        source_message_id: Some("message-1".into()),
        auto_decapsulate_for_actions: vec!["tool".into()],
        manual_access_only: true,
    }
}

const ID: &str = "11111111-2222-4333-8444-555555555555";

/// A secret by each door, looks at them, and one that was forgotten.
async fn some(s: &impl SecretsService) {
    for text in ["one", "two"] {
        let stored = s.store_secret("a name".into(), text.into(), me()).await;
        stored.expect("stored");
    }
    let actions = vec!["tool".into()];
    let claimed = s.try_claim_secret("three", "claimed", Sensitivity::Low, actions, me());
    claimed.await.expect("claimed");
    let four = s.store_detected_secret(detected(ID, "four"), me()).await;
    four.expect("kept");
    let read = s.retrieve_secret("a name", me()).await;
    assert_eq!(read.expect("read").as_deref(), Some("two"));
    let gone = s.store_secret("gone".into(), "gone".into(), me()).await;
    gone.expect("stored");
    let newest = uuids(s).await.remove(0);
    assert!(s.forget_secret(&newest, me()).await.expect("forgotten"));
    let config = FilterUpdateRequest {
        config_id: "global".into(),
        new_config: serde_json::json!({"patterns": []}),
    };
    s.update_filter_config(config, me()).await.expect("set");
}

fn forgotten_by_the_process(keys: &[Row]) {
    for key in keys {
        software_keys_remove(text_of(key, "key_ref"));
    }
}

/// AT-THE-CUT: it goes, and the next one stays.
#[tokio::test]
async fn what_sqlite_sealed_under_a_software_key_opens_here() {
    let (store, secrets) = sqlite().await;
    let first = secrets.rotate_master_key(None, me()).await.expect("a key");
    some(&secrets).await;
    let second = secrets.rotate_master_key(None, me()).await.expect("a key");
    let done = secrets.reencrypt_all(second.clone(), me()).await;
    assert!(done.expect("changed").success);
    let ceg = moved(&store).await;
    assert_eq!(all_of(&ceg).await, all_of(&secrets).await);
    assert_eq!(texts(&ceg).await, set_of(&["one", "two", "three", "four"]));
    assert_eq!(texts(&secrets).await.len(), 4);
    // what is known again under this key is known here too, and the next number is the next
    for is_there in [false, true] {
        assert_eq!(claim(&secrets, "five").await, is_there);
        assert_eq!(claim(&ceg, "five").await, is_there);
    }
    let last = |logs: Vec<AccessLogEntry>| logs[0].log_id;
    assert_eq!(
        last(ceg.get_access_logs(None, 1).await.expect("logs")),
        last(secrets.get_access_logs(None, 1).await.expect("logs")),
    );
    // without the keys nothing opens in either, and with them all does
    let refs = [first, second].map(|k| key_ref_of(&k).to_owned());
    let bytes = refs
        .clone()
        .map(|k| software_keys_get(&k).expect("its bytes"));
    refs.iter().for_each(|k| software_keys_remove(k));
    assert_eq!(all_of(&ceg).await.len(), all_of(&secrets).await.len());
    assert!(texts(&ceg).await.is_empty() && texts(&secrets).await.is_empty());
    let stats = ceg.get_service_stats().await.expect("the statistics");
    assert_eq!(stats.master_key, MasterKeyState::GoneWithTheProcess);
    for (key, bytes) in refs.into_iter().zip(bytes) {
        software_keys_put(key, bytes).expect("back");
    }
    assert_eq!(texts(&ceg).await.len(), 5);
}

/// The same from the file.
#[tokio::test]
async fn what_sqlite_left_under_a_software_key_opens_here() {
    let left = left_under_software_keys().await;
    let ceg = with_rows(&left).await;
    assert_eq!(told(&ceg).await, left.said);
    assert_eq!(texts(&ceg).await, set_of(&["one", "two", "three", "four"]));
    // there a change ended the knowing-again, so the text is a new one once
    for is_there in [false, true] {
        assert_eq!(claim(&ceg, "three").await, is_there);
    }
    // the next number is the next
    let looks = left.of(&LOOKS);
    let highest = looks.iter().map(|row| row.int("log_id").expect("a number"));
    let ceg = with_rows(&left).await;
    let none = ceg.forget_secret(&Uuid::new_v4().to_string(), me()).await;
    assert!(!none.expect("none"));
    let last = ceg.get_access_logs(None, 1).await.expect("the looks");
    assert_eq!(Some(last[0].log_id - 1), highest.max());
}

/// Whether the claim found one.
async fn claim(s: &impl SecretsService, text: &str) -> bool {
    let claim = s.try_claim_secret(text, "d", Sensitivity::Low, vec![], me());
    matches!(
        claim.await.expect("claimed"),
        ClaimResult::AlreadyClaimed(_)
    )
}

/// AT-THE-CUT: it goes, and the next one stays.
#[tokio::test]
async fn what_sqlite_sealed_under_a_seed_opens_here() {
    let _one = ONE.lock().await;
    let _platform = Platform::new();
    let (store, secrets) = sqlite().await;
    secrets.rotate_master_key(None, me()).await.expect("a key");
    some(&secrets).await;
    let sealed = secrets.migrate_to_hardware_key(me()).await;
    sealed.expect("sealed");
    let five = secrets.store_secret("five".into(), "five".into(), me());
    five.await.expect("stored");
    let ceg = moved(&store).await;
    forgotten_by_the_process(&rows_of(&store, &KEYS));
    assert_eq!(
        texts(&ceg).await,
        set_of(&["one", "two", "three", "four", "five"])
    );
    let stats = ceg.get_service_stats().await.expect("the statistics");
    assert!(stats.hardware_key_active);
    assert!(!claim(&ceg, "a new one").await && claim(&ceg, "a new one").await);
}

/// The same from the file.
#[tokio::test]
async fn what_sqlite_left_under_a_seed_opens_here() {
    let _one = ONE.lock().await;
    let platform = Platform::new();
    platform.0.store(SEED, &SEEDS[0]).expect("the seed");
    // AT-THE-CUT
    let (store, secrets) = sqlite().await;
    let key = secrets.rotate_master_key(Some(vec![1; 32]), me()).await;
    key.expect("a key");
    some(&secrets).await;
    let sealed = secrets.migrate_to_hardware_key(me()).await;
    sealed.expect("sealed");
    let five = secrets.store_secret("five".into(), "five".into(), me());
    five.await.expect("stored");
    let mut left = Left::new(&store);
    left.said = told(&secrets).await; // AT-THE-CUT, to here
    let left = of_sqlite("under_a_seed", &left);
    let ceg = with_rows(&left).await;
    // the seed alone opens them, for the process has no key of this store
    forgotten_by_the_process(&left.of(&KEYS));
    assert_eq!(told(&ceg).await, left.said);
    assert_eq!(
        texts(&ceg).await,
        set_of(&["one", "two", "three", "four", "five"])
    );
    let stats = ceg.get_service_stats().await.expect("the statistics");
    assert!(stats.hardware_key_active);
    assert!(!claim(&ceg, "a new one").await && claim(&ceg, "a new one").await);
}

/// Until 63.12.0 a store got a second seed without a word where the folder of the first was gone. What is under which is not
/// written down: each seed opens its own, and the store says the same as SQLite's of both, also when the key is changed.
/// AT-THE-CUT: it goes, and the next one stays.
#[tokio::test]
async fn a_store_with_two_seeds_opens_with_each_what_is_under_it() {
    let _one = ONE.lock().await;
    let platform = Platform::new();
    let (store, secrets) = sqlite().await;
    secrets.rotate_master_key(None, me()).await.expect("a key");
    some(&secrets).await;
    let sealed = secrets.migrate_to_hardware_key(me()).await;
    sealed.expect("sealed");
    let first = platform.loses_the_seed();
    let second = [7; 32];
    platform.0.store(SEED, &second).expect("another seed");
    forgotten_by_the_process(&rows_of(&store, &KEYS));
    let later = secrets.store_secret("later".into(), "later".into(), me());
    later.await.expect("stored");
    let ceg = moved(&store).await;
    for (seed, opens) in [
        (&first[..], &["one", "two", "three", "four"][..]),
        (&second[..], &["later"][..]),
    ] {
        platform.0.store(SEED, seed).expect("this seed");
        forgotten_by_the_process(&rows_of(&store, &KEYS));
        assert_eq!(texts(&ceg).await, set_of(opens));
        assert_eq!(texts(&secrets).await, set_of(opens));
    }
    // the second seed is there: what is under the first is told as left behind, and the key stays
    let (theirs, ours) = (change(&secrets).await, change(&ceg).await);
    assert_eq!(ours, theirs);
    assert_eq!((ours.0, ours.1, ours.2.len()), (false, 1, 4));
    for stats in [
        secrets.get_service_stats().await,
        ceg.get_service_stats().await,
    ] {
        let stats = stats.expect("the statistics");
        assert!(
            stats.hardware_key_active,
            "the sealed one is the active one"
        );
        assert_eq!(stats.rotation_count, 1);
    }
    assert_eq!(texts(&ceg).await, set_of(&["later"]));
    platform.0.store(SEED, &first).expect("the first seed");
    forgotten_by_the_process(&rows_of(&store, &KEYS)[1..2]);
    // what went to the new key opens beside it
    assert_eq!(texts(&ceg).await.len(), 5);
}

/// The same from the file.
#[tokio::test]
async fn a_store_that_sqlite_left_with_two_seeds_opens_with_each_what_is_under_it() {
    let _one = ONE.lock().await;
    let platform = Platform::new();
    platform.0.store(SEED, &SEEDS[0]).expect("the first seed");
    // AT-THE-CUT
    let (store, secrets) = sqlite().await;
    let key = secrets.rotate_master_key(Some(vec![1; 32]), me()).await;
    key.expect("a key");
    some(&secrets).await;
    let sealed = secrets.migrate_to_hardware_key(me()).await;
    sealed.expect("sealed");
    platform.0.store(SEED, &SEEDS[1]).expect("another seed");
    forgotten_by_the_process(&rows_of(&store, &KEYS));
    let later = secrets.store_secret("later".into(), "later".into(), me());
    later.await.expect("stored");
    let mut left = Left::new(&store);
    left.said = serde_json::json!(change(&secrets).await); // AT-THE-CUT, to here
    let left = of_sqlite("under_two_seeds", &left);
    let ceg = with_rows(&left).await;
    for (seed, opens) in [
        (SEEDS[0], &["one", "two", "three", "four"][..]),
        (SEEDS[1], &["later"][..]),
    ] {
        platform.0.store(SEED, &seed).expect("this seed");
        forgotten_by_the_process(&left.of(&KEYS));
        assert_eq!(texts(&ceg).await, set_of(opens));
    }
    let done = change(&ceg).await;
    assert_eq!(serde_json::json!(done), left.said);
    assert_eq!((done.0, done.1, done.2.len()), (false, 1, 4));
    let stats = ceg.get_service_stats().await.expect("the statistics");
    assert!(stats.hardware_key_active && stats.rotation_count == 1);
    assert_eq!(texts(&ceg).await, set_of(&["later"]));
}

/// A new key, and all under it.
async fn change(s: &impl SecretsService) -> (bool, u64, Vec<String>) {
    let key = s.rotate_master_key(None, me()).await.expect("a key");
    let done = s.reencrypt_all(key, me()).await.expect("an answer");
    (done.success, done.secrets_reencrypted, done.failures)
}

/// The records that this store writes have the columns, the kinds of values and the forms of time of SQLite's.
#[tokio::test]
async fn a_record_is_written_as_sqlite_writes_it() {
    /// A text with other digits and letters where they are drawn or are the time.
    type Shape = BTreeMap<String, String>;
    fn shape(row: &Row) -> Shape {
        let drawn = regex::Regex::new(
            r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}|\d{4}-\d\d-\d\d[T ][\d:.]+",
        );
        let drawn = drawn.expect("a pattern");
        let cells = row.cells().map(|(column, cell)| {
            let value = match cell {
                Cell::Bytes(b) => format!("{} bytes", b.len()),
                Cell::Text(t) => {
                    let blank =
                        |of: &regex::Captures| of[0].replace(|c: char| c.is_ascii_hexdigit(), "0");
                    drawn.replace_all(t, blank).into_owned()
                }
                other => format!("{other:?}"),
            };
            (column.to_owned(), value)
        });
        cells.collect()
    }
    let (store, secrets) = sqlite().await; // AT-THE-CUT
    let ceg = CegBackend::open_in_memory().await.expect("a store");
    async fn a_life(s: &impl SecretsService) {
        s.rotate_master_key(None, me()).await.expect("a key");
        some(s).await;
        s.test_encryption().await.expect("it works");
        assert!(change(s).await.0);
        let none = s.recall_secret(ID, "why".into(), me(), false).await;
        none.expect("an answer");
        let id = s.store_detected_secret(detected(ID, "other"), me()).await;
        assert!(matches!(id, Err(SecretsError::InvalidArgument(_))));
    }
    a_life(&secrets).await; // AT-THE-CUT
    a_life(&ceg).await;
    // AT-THE-CUT
    let mut now: BTreeMap<String, Vec<Shape>> = BTreeMap::new();
    for table in TABLES {
        let mut theirs: Vec<_> = rows_of(&store, table).iter().map(shape).collect();
        for row in &mut theirs {
            // SQLite names the id in this text, and this store names none
            if let Some(error) = row.get_mut("error") {
                *error = error.replace("00000000-0000-0000-0000-000000000000 ", "");
            }
        }
        theirs.sort();
        now.insert(table.name.to_owned(), theirs);
    } // AT-THE-CUT, to here
    let theirs = of_sqlite("records", &now);
    assert_eq!(now, theirs); // AT-THE-CUT
    for table in TABLES {
        let mut ours: Vec<_> = held(&ceg, table).await.iter().map(shape).collect();
        ours.sort();
        assert!(!ours.is_empty());
        assert_eq!(ours, theirs[table.name], "{}", table.name);
    }
}

/// Rows of one moment, and rows whose times are written in both ways: the order is the one of the texts.
#[tokio::test]
async fn times_are_in_the_order_of_their_texts() {
    let (store, secrets) = sqlite().await; // AT-THE-CUT
    let times = [
        "2026-05-01 23:59:59.999",
        "2026-05-02T00:00:00.000001Z",
        "2026-05-02 00:00:00.000",
        "2026-05-02 10:00:00.000",
        "2026-05-02 10:00:00.000",
        "2026-05-02T09:00:00.000000Z",
        "2026-05-03 00:00:00.000",
    ];
    let one = left_under_software_keys().await.of(&SECRETS).remove(0);
    let rows = times.iter().enumerate().map(|(n, at)| {
        let mut row = one.clone();
        row.set("secret_uuid", format!("00000000-0000-4000-8000-{n:012}"))
            .set("created_at", *at)
            .set(NTH, n as i64 + 1);
        row
    });
    let rows: Vec<Row> = rows.collect();
    let ceg = CegBackend::open_in_memory().await.expect("a store");
    put(&ceg, &SECRETS, rows.clone()).await;
    // AT-THE-CUT
    {
        let conn = store.conn_handle();
        let conn = conn.lock();
        for row in &rows {
            conn.execute(
                "INSERT INTO cirislens_secrets_secrets (secret_uuid, encrypted_value, encryption_key_ref, salt, nonce, \
                 description, sensitivity_level, detected_pattern, created_at) VALUES (?1, x'00', 'k', x'00', x'00', 'a name', \
                 'medium', 'manual', ?2)",
                [text_of(row, "secret_uuid"), text_of(row, "created_at")],
            )
            .expect("a row");
        }
    }
    let day =
        |d: u32, h: u32| chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 5, d, h, 0, 0).single();
    let asked = [None, day(2, 0), day(2, 9), day(2, 10), day(3, 0), day(4, 0)];
    let far = [
        Some(DateTime::<Utc>::MAX_UTC),
        Some(DateTime::<Utc>::MIN_UTC),
    ];
    let asked: Vec<_> = asked.into_iter().chain(far).collect();
    let (mut lists, mut now, mut all) = (0, vec![], vec![]);
    for created_after in &asked {
        for created_before in &asked {
            for limit in [0, 1, 3, 99] {
                let filter = SecretsListFilter {
                    created_after: *created_after,
                    created_before: *created_before,
                    ..Default::default()
                };
                let at = |all: Result<Vec<SecretReference>, SecretsError>| -> Vec<_> {
                    let all = all.expect("a list").into_iter();
                    all.map(|r| (r.created_at, r.uuid)).collect()
                };
                let theirs = at(secrets.list_stored_secrets(limit, filter.clone()).await); // AT-THE-CUT
                let ours = at(ceg.list_stored_secrets(limit, filter).await);
                assert_eq!(ours, theirs, "{created_after:?} {created_before:?} {limit}"); // AT-THE-CUT
                lists += usize::from(!ours.is_empty());
                now.push(theirs); // AT-THE-CUT
                all.push(ours);
            }
        }
    }
    assert!(lists > 50, "{lists}");
    assert_eq!(all, of_sqlite("lists_by_time", &now));
}

/// A secret that comes while the key is changed is not left under the old one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_comes_during_a_change_goes_to_the_new_key_too() {
    let ceg = Arc::new(CegBackend::open_in_memory().await.expect("a store"));
    ceg.rotate_master_key(None, me()).await.expect("a key");
    ceg.store_secret("first".into(), "first".into(), me())
        .await
        .expect("stored");
    let new = ceg.rotate_master_key(None, me()).await.expect("a key");
    // they store all the time, so one is always sealed and not yet written
    let is_over = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut writers = vec![];
    for n in 0..2 {
        let (ceg, is_over) = (Arc::clone(&ceg), Arc::clone(&is_over));
        writers.push(tokio::spawn(async move {
            for m in 1.. {
                let text = format!("{n} {m}");
                let stored = ceg.store_secret(text.clone(), text, me()).await;
                stored.expect("stored");
                if is_over.load(std::sync::atomic::Ordering::SeqCst) {
                    return m;
                }
            }
            0
        }));
    }
    let done = ceg.reencrypt_all(new.clone(), me()).await.expect("changed");
    assert!(done.success && done.secrets_reencrypted > 1);
    is_over.store(true, std::sync::atomic::Ordering::SeqCst);
    let mut stored = 1;
    for writer in writers {
        stored += writer.await.expect("it stored all");
    }
    let rows = held(&ceg, &SECRETS).await;
    assert_eq!(rows.len(), stored);
    let to = key_ref_of(&new);
    let left = rows
        .iter()
        .filter(|row| text_of(row, "encryption_key_ref") != to);
    assert_eq!(left.count(), 0);
    assert_eq!(texts(&*ceg).await.len(), stored);
}

/// Make the record of this key unreadable.
async fn damage(ceg: &CegBackend, table: &'static Table, key: Vec<u8>) {
    let done: Result<(), SecretsError> = ceg
        .store("a_damage", move |store| {
            assert!(table.has(store, &key)?);
            let mut batch = Batch::default();
            batch.put(table.rows, key, b"{".to_vec());
            Ok(batch.write(store)?)
        })
        .await;
    done.expect("damaged");
}

#[tokio::test]
async fn a_damaged_record_is_never_taken_for_none() {
    let _one = ONE.lock().await;
    let _platform = Platform::new();
    let ceg = CegBackend::open_in_memory().await.expect("a store");
    ceg.rotate_master_key(None, me()).await.expect("a key");
    some(&ceg).await;
    let sealed = ceg.migrate_to_hardware_key(me()).await.expect("sealed");
    // the newest of a name: an error, and not the one before it
    let newest = ceg.list_stored_secrets(99, Default::default()).await;
    let newest = newest.expect("a list").into_iter();
    let newest = newest
        .filter(|r| r.description == "a name")
        .map(|r| r.uuid)
        .next()
        .expect("one");
    damage(&ceg, &SECRETS, SECRETS.at(&[&newest])).await;
    let read = ceg.retrieve_secret("a name", me()).await;
    assert!(matches!(read, Err(SecretsError::Backend(_))), "{read:?}");
    let recalled = ceg.recall_secret(&newest, "why".into(), me(), true).await;
    assert!(matches!(recalled, Err(SecretsError::Backend(_))));
    assert_eq!(texts(&ceg).await, set_of(&["one", "three", "four"]));
    // it can be forgotten, and then the one before it is the newest
    assert!(ceg.forget_secret(&newest, me()).await.expect("forgotten"));
    let read = ceg.retrieve_secret("a name", me()).await.expect("read");
    assert_eq!(read.as_deref(), Some("one"));
    // one that the agent has can be given again when what is left of it is forgotten
    damage(&ceg, &SECRETS, SECRETS.at(&[ID])).await;
    assert!(ceg.forget_secret(ID, me()).await.expect("forgotten"));
    let again = ceg.store_detected_secret(detected(ID, "four"), me()).await;
    assert!(matches!(again, Ok(ClaimResult::Stored(_))), "{again:?}");

    // the record of the active key
    let key_ref = key_ref_of(&sealed).to_owned();
    damage(&ceg, &KEYS, KEYS.at(&[&key_ref])).await;
    software_keys_remove(&key_ref);
    let stats = ceg.get_service_stats().await.expect("the statistics");
    assert_eq!(stats.master_key, MasterKeyState::Unknown);
    let stored = ceg.store_secret("b".into(), "b".into(), me()).await;
    assert!(
        matches!(stored, Err(SecretsError::Backend(_))),
        "{stored:?}"
    );
    // what is under it opens with the seed, and goes to a new key
    assert_eq!(texts(&ceg).await, set_of(&["one", "three", "four"]));
    assert_eq!(change(&ceg).await, (true, 3, vec![]));
    assert_eq!(texts(&ceg).await, set_of(&["one", "three", "four"]));
}

/// A change to a sealed key that left something behind is under the seed already, though the key is not the active one. So
/// where the seed is gone no other is made.
#[tokio::test]
async fn no_second_seed_is_made_beside_a_half_done_change() {
    let _one = ONE.lock().await;
    let platform = Platform::new();
    let ceg = CegBackend::open_in_memory().await.expect("a store");
    ceg.rotate_master_key(None, me()).await.expect("a key");
    some(&ceg).await;
    let mut row = held(&ceg, &SECRETS).await.remove(0);
    row.set("encrypted_value", vec![1_u8; 40]);
    put(&ceg, &SECRETS, vec![row.clone()]).await;
    let sealed = ceg.migrate_to_hardware_key(me()).await.unwrap_err();
    assert!(matches!(sealed, SecretsError::Crypto(_)));
    assert!(!sealed.to_string().contains(text_of(&row, "secret_uuid")));
    let under_it = texts(&ceg).await;
    assert_eq!(under_it.len(), 3);
    let seed = platform.loses_the_seed();
    let again = ceg.migrate_to_hardware_key(me()).await;
    assert!(
        matches!(again, Err(SecretsError::HardwareKeyUnavailable(_))),
        "{again:?}"
    );
    assert_eq!((platform.made(), platform.0.exists(SEED)), (1, false));
    platform.0.store(SEED, &seed).expect("the folder is back");
    forgotten_by_the_process(&held(&ceg, &KEYS).await[..]);
    assert_eq!(texts(&ceg).await, under_it);
}

/// A key of another store of this process is not taken: what went under it would be lost with the process.
#[tokio::test]
async fn a_key_without_a_record_is_not_taken() {
    let (ceg, other) = (
        CegBackend::open_in_memory().await.expect("a store"),
        CegBackend::open_in_memory().await.expect("a store"),
    );
    ceg.rotate_master_key(None, me()).await.expect("a key");
    some(&ceg).await;
    let (secrets, keys) = (held(&ceg, &SECRETS).await, held(&ceg, &KEYS).await);
    let others = other.rotate_master_key(None, me()).await.expect("a key");
    let taken = ceg.reencrypt_all(others, me()).await;
    assert!(matches!(taken, Err(SecretsError::Backend(_))), "{taken:?}");
    assert_eq!(held(&ceg, &SECRETS).await, secrets);
    assert_eq!(held(&ceg, &KEYS).await, keys);
}

/// A store on a played disk, which is cut behind every operation of each call.
struct Cut {
    files: SimFiles,
    ceg: CegBackend,
    /// What the secrets say now.
    texts: BTreeSet<String>,
}

fn opened_on(disk: ceg_store::sim::Disk) -> (SimFiles, CegBackend) {
    let files = SimFiles::from_disk(disk, false);
    let ceg = CegBackend::open_on(&files).expect("it opens");
    (files, ceg)
}

impl Cut {
    fn new() -> Self {
        let files = SimFiles::new().deletes_are_safe();
        let ceg = CegBackend::open_on(&files).expect("a store");
        Self {
            files,
            ceg,
            texts: BTreeSet::new(),
        }
    }

    /// `call` was made since operation `from`. Every cut in it leaves what was before or what is now, whole, and both open.
    /// `gone`: what is in no file once it has happened.
    async fn holds(&mut self, name: &str, from: u64, before: Vec<String>, gone: &[Vec<u8>]) {
        let then = std::mem::replace(&mut self.texts, texts_on(&self.files).await);
        let (_, now) = opened_on(self.files.disk());
        let after = now.everything().expect("a look");
        assert_ne!(before, after, "{name} does nothing");
        let record = self.files.record();
        let to = record.len();
        let mut replay = record.replay(1);
        let (mut seen, mut lacking, mut disks) = ([0, 0], 0, 0);
        for operation in from as usize..=to {
            while replay.done() < operation && replay.step() {}
            let whole = replay.disk(1, &mut Rng(1));
            for variant in 0..8 {
                let seed = crate::store::ceg::shifted(variant << 32 | operation as u64);
                let disk = replay.disk(variant, &mut Rng(seed));
                disks += 1;
                lacking += usize::from(disk.0 != whole.0);
                let (files, ceg) = opened_on(disk);
                let look = ceg.everything().expect("a look");
                let which = [&before, &after].iter().position(|l| **l == look);
                let which = which.unwrap_or_else(|| {
                    panic!("{name}, operation {operation}, disk {variant}: a third state")
                });
                assert!(operation < to || which == 1, "{name}: what had returned");
                if seen[which] == 0 {
                    let wanted = [&then, &self.texts][which];
                    assert_eq!(texts(&ceg).await, *wanted, "{name}");
                }
                seen[which] += 1;
                if which == 1 {
                    for (file, bytes) in &files.disk().0 {
                        let has = |g: &Vec<u8>| bytes.windows(g.len()).any(|w| w == &g[..]);
                        assert!(!gone.iter().any(has), "{name}: it is still in {file}");
                    }
                }
            }
        }
        assert!(seen.iter().all(|n| *n > 0), "{name}: {seen:?}");
        assert!(lacking * 8 > disks, "{name}: {lacking} of {disks}");
        println!(
            "{name}: {disks} disks, before {}, after {}",
            seen[0], seen[1]
        );
    }

    /// The sealed bytes that are held, as they are in the files.
    async fn sealed(&self) -> Vec<Vec<u8>> {
        let rows = held(&self.ceg, &SECRETS).await;
        let bytes = rows
            .iter()
            .filter_map(|row| row.bytes("encrypted_value").ok());
        bytes.map(|b| hex::encode(b).into_bytes()).collect()
    }
}

/// Read on a copy of the disk, for a look at a secret is written down.
async fn texts_on(files: &SimFiles) -> BTreeSet<String> {
    texts(&opened_on(files.disk()).1).await
}

/// **The power goes at every step** of each call that changes a key, and of the others. What a secret says can be read with a key
/// that is there: a software key as long as the process has it, a sealed one from its seed alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_cut_leaves_every_secret_readable() {
    let _one = ONE.lock().await;
    let _platform = Platform::new();
    let mut cut = Cut::new();
    /// The state before, the call, and the cuts in it.
    macro_rules! cut_in {
        ($name:literal, $gone:expr, $ceg:ident => $call:expr) => {{
            let before = opened_on(cut.files.disk()).1.everything().expect("a look");
            let from = cut.files.operations();
            let $ceg = &cut.ceg;
            let said = $call.await;
            let gone: Vec<Vec<u8>> = $gone;
            // a sealed key is made again from its seed
            for key in held(&cut.ceg, &KEYS).await.iter().filter(|k| is_sealed(k)) {
                software_keys_remove(text_of(key, "key_ref"));
            }
            cut.holds($name, from, before, &gone).await;
            said
        }};
    }
    let first = cut_in!("the first key", vec![], ceg => ceg.rotate_master_key(None, me()));
    first.expect("a key");
    for text in ["one", "two", "three"] {
        let stored = cut_in!("a secret is stored", vec![], ceg => ceg.store_secret(text.into(), text.into(), me()));
        stored.expect("stored");
    }
    let read = cut_in!("one is read", vec![], ceg => ceg.retrieve_secret("one", me()));
    assert_eq!(read.expect("read").as_deref(), Some("one"));
    let second = cut_in!("another key waits", vec![], ceg => ceg.rotate_master_key(None, me()));
    let second = second.expect("a key");
    let old = cut.sealed().await;
    assert_eq!(old.len(), 3);
    let done = cut_in!("all go under it", old, ceg => ceg.reencrypt_all(second, me()));
    assert!(done.expect("changed").success);
    let old = cut.sealed().await;
    let sealed =
        cut_in!("all go under a sealed key", old, ceg => ceg.migrate_to_hardware_key(me()));
    sealed.expect("sealed");
    let old = cut.sealed().await;
    let sealed =
        cut_in!("and under a sealed key again", old, ceg => ceg.migrate_to_hardware_key(me()));
    sealed.expect("sealed");
    let uuid = uuids(&cut.ceg).await.remove(0);
    let row = held(&cut.ceg, &SECRETS).await;
    let row = row.iter().find(|r| text_of(r, "secret_uuid") == uuid);
    let old = row.expect("it").bytes("encrypted_value").expect("sealed");
    let old = vec![hex::encode(old).into_bytes()];
    let gone = cut_in!("one is forgotten", old, ceg => ceg.forget_secret(&uuid, me()));
    assert!(gone.expect("forgotten"));
    assert_eq!(cut.texts, set_of(&["one", "two"]));
}

/// Looks of every age, in both forms of a time, one without a time, and more of them than go in one commit: the same go as on
/// SQLite, and the next number is the same, also when the newest are gone.
#[tokio::test]
async fn old_looks_go_as_on_sqlite_and_their_numbers_never_come_again() {
    use crate::maintenance::sqlite::SqliteMaintenanceBackend; // AT-THE-CUT
    use crate::maintenance::{ArchiveWindow, MaintenanceService as _};
    let (store, secrets) = sqlite().await; // AT-THE-CUT
    let theirs = SqliteMaintenanceBackend::new(store.conn_handle()); // AT-THE-CUT
    let day = |days: i64, minutes: i64| {
        now() - chrono::Duration::days(days) + chrono::Duration::minutes(minutes)
    };
    let mut times = vec!["no time".to_owned()];
    for at in [day(400, 0), day(30, -5), day(30, 5), day(29, 0), day(0, 0)] {
        times.extend([filled_in(at), fmt_datetime(at)]);
    }
    times.extend((0..AT_ONCE as i64 + 50).map(|n| filled_in(day(90, n))));
    // the clock was set back: the highest number has an old time
    times.push(filled_in(day(60, 0)));
    let looks = times.iter().enumerate().map(|(n, at)| {
        let mut row = Row::default();
        row.set("log_id", n as i64 + 1)
            .set("accessor", "me")
            .set("operation", "store")
            .set("success", 1)
            .set("created_at", at.as_str());
        row
    });
    let looks: Vec<Row> = looks.collect();
    // AT-THE-CUT
    for at in &times {
        let conn = store.conn_handle();
        let sql = "INSERT INTO cirislens_secrets_access_log (accessor, operation, success, created_at) VALUES ('me', 'store', 1, ?1)";
        conn.lock().execute(sql, [at]).expect("a look");
    }
    let ceg = CegBackend::open_in_memory().await.expect("a store");
    assert_eq!(rows_of(&store, &LOOKS), looks); // AT-THE-CUT
    put(&ceg, &LOOKS, looks).await;
    let nobody = Uuid::new_v4().to_string();
    let highest = times.len() as i64;
    // how many go, and which are there behind it beside the one that is noted then. The first has no time, and stays (a habit of SQLite's)
    let young = [1, 6, 7, 8, 9, 10, 11];
    let steps = [
        (
            ArchiveWindow::SubstrateDefault,
            4 + AT_ONCE + 50 + 1,
            young.to_vec(),
        ),
        (
            ArchiveWindow::SubstrateDefault,
            0,
            [&young[..], &[highest + 1]].concat(),
        ),
        // of the first ones those with a time, and what was noted since
        (ArchiveWindow::Custom { seconds: 0 }, 6 + 2, vec![1]),
        (ArchiveWindow::Custom { seconds: 0 }, 1, vec![1]),
    ];
    for (n, (window, go, mut stay)) in steps.into_iter().enumerate() {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let old = theirs.archive_expired(window).await.expect("the upkeep"); // AT-THE-CUT
        let new = ceg.archive_expired(window).await.expect("the upkeep");
        let name = "secrets_access_log";
        assert_eq!(old.per_module[name], go); // AT-THE-CUT
        assert_eq!(new.per_module[name], go);
        assert!(!secrets.forget_secret(&nobody, me()).await.expect("none")); // AT-THE-CUT
        assert!(!ceg.forget_secret(&nobody, me()).await.expect("none"));
        let ids = |rows: Vec<Row>| -> Vec<i64> {
            let ids = rows.iter().map(|row| row.int("log_id").expect("a number"));
            ids.collect()
        };
        stay.push(highest + 1 + n as i64);
        assert_eq!(ids(held(&ceg, &LOOKS).await), stay);
        assert_eq!(ids(rows_of(&store, &LOOKS)), stay); // AT-THE-CUT
    }
}

/// The content master was lost with other facts, and the seed is missing. New content keys are ordered, and no second seed is made,
/// for the secrets are under the one that is missing. With it they open again.
#[tokio::test]
async fn an_order_of_content_keys_makes_no_second_seed() {
    use crate::federation::{BlobError, BlobStorage as _};
    let _one = ONE.lock().await;
    let platform = Platform::new();
    let folder = tempfile::tempdir().expect("a folder");
    let ceg = CegBackend::open(folder.path()).await.expect("a store");
    let sealed = ceg.migrate_to_hardware_key(me()).await.expect("sealed");
    let stored = ceg.store_secret("a".into(), "one".into(), me()).await;
    stored.expect("stored");
    drop(ceg);
    crate::store::ceg::lost::say(folder.path()).expect("written");
    let seed = platform.loses_the_seed();
    software_keys_remove(key_ref_of(&sealed));
    let ceg = CegBackend::open_anew(folder.path()).await.expect("a store");
    let master = ceg.load_or_init_content_master_row().await;
    assert!(matches!(master, Err(BlobError::ContentKeyMissing(_))));
    assert_eq!(ceg.make_new_content_keys().await.expect("made").len(), 2);
    let master = ceg.load_or_init_content_master_row().await;
    assert_eq!(master.expect("the master").key_kind, "software");
    assert_eq!((platform.made(), platform.0.exists(SEED)), (1, false));
    platform.0.store(SEED, &seed).expect("the seed is back");
    let read = ceg.retrieve_secret("a", me()).await.expect("read");
    assert_eq!(read.as_deref(), Some("one"));
}

/// Which keys are active, by their records.
async fn active_keys(ceg: &CegBackend) -> Vec<String> {
    let keys = held(ceg, &KEYS).await;
    let active = keys.iter().filter(|key| is_active(key));
    active
        .map(|key| text_of(key, "key_ref").to_owned())
        .collect()
}

/// The ids of the secrets with this description, the newest first.
async fn of_name(s: &impl SecretsService, name: &str) -> Vec<String> {
    let all = s.list_stored_secrets(99, Default::default()).await;
    let all = all.expect("a list").into_iter();
    all.filter(|r| r.description == name)
        .map(|r| r.uuid)
        .collect()
}

/// A secret whose record cannot be read is still under the old key. So that key stays the active one, whoever asks for a change, until
/// the secret is forgotten.
#[tokio::test]
async fn no_key_is_put_away_while_a_secret_under_it_cannot_be_read() {
    let _one = ONE.lock().await;
    let _platform = Platform::new();
    let ceg = CegBackend::open_in_memory().await.expect("a store");
    let old = ceg.rotate_master_key(None, me()).await.expect("a key");
    some(&ceg).await;
    let lost = of_name(&ceg, "a name").await.remove(0);
    let key = SECRETS.at(&[&lost]);
    damage(&ceg, &SECRETS, key.clone()).await;
    let new = ceg.rotate_master_key(None, me()).await.expect("a key");
    for _ in 0..2 {
        let done = ceg
            .reencrypt_all(new.clone(), me())
            .await
            .expect("an answer");
        assert_eq!((done.success, done.secrets_reencrypted), (false, 3));
        assert_eq!(done.failures, [hex::encode(&key)]);
        assert_eq!(active_keys(&ceg).await, [key_ref_of(&old)]);
    }
    let sealed = ceg.migrate_to_hardware_key(me()).await;
    assert!(matches!(sealed, Err(SecretsError::Crypto(_))));
    assert_eq!(active_keys(&ceg).await, [key_ref_of(&old)]);
    assert_eq!(texts(&ceg).await, set_of(&["one", "three", "four"]));
    assert!(ceg.forget_secret(&lost, me()).await.expect("forgotten"));
    let done = ceg.reencrypt_all(new.clone(), me()).await.expect("changed");
    assert_eq!((done.success, done.secrets_reencrypted), (true, 3));
    assert_eq!(active_keys(&ceg).await, [key_ref_of(&new)]);
    // one that is under the new key already holds no other back
    damage(&ceg, &SECRETS, SECRETS.at(&[ID])).await;
    let done = ceg.reencrypt_all(new.clone(), me()).await.expect("changed");
    assert_eq!((done.success, done.secrets_reencrypted), (true, 2));
    assert_eq!(active_keys(&ceg).await, [key_ref_of(&new)]);
}

/// Of a secret that cannot be read nobody knows the text: who brings it again has it kept a second time, and that is counted. Its id goes to no
/// other secret. Once it is forgotten the id is free.
#[tokio::test]
async fn a_text_that_cannot_be_read_is_kept_again_and_that_is_counted() {
    let ceg = CegBackend::open_in_memory().await.expect("a store");
    ceg.rotate_master_key(None, me()).await.expect("a key");
    some(&ceg).await;
    let claimed = of_name(&ceg, "claimed").await.remove(0);
    damage(&ceg, &SECRETS, SECRETS.at(&[&claimed])).await;
    damage(&ceg, &SECRETS, SECRETS.at(&[ID])).await;
    let count = async || {
        let n: Result<u64, SecretsError> = ceg
            .store("a_count", |store| Ok(SECRETS.count(store)?))
            .await;
        n.expect("a count")
    };
    assert_eq!(count().await, 4);
    for (id, text) in [(claimed.as_str(), "three"), (ID, "four"), (ID, "another")] {
        let again = ceg.store_detected_secret(detected(id, text), me()).await;
        assert!(matches!(again, Err(SecretsError::Backend(_))), "{again:?}");
    }
    assert_eq!(count().await, 4);
    assert_eq!(ceg.absence().given("try_claim_secret"), 0);
    assert!(!claim(&ceg, "three").await);
    assert_eq!(ceg.absence().given("try_claim_secret"), 1);
    assert!(claim(&ceg, "three").await);
    assert_eq!(count().await, 5);
    assert!(ceg.forget_secret(ID, me()).await.expect("forgotten"));
    let again = ceg.store_detected_secret(detected(ID, "four"), me()).await;
    assert!(matches!(again, Ok(ClaimResult::Stored(_))), "{again:?}");
    let again = ceg.store_detected_secret(detected(ID, "four"), me()).await;
    assert!(matches!(again, Ok(ClaimResult::AlreadyClaimed(_))));
}

/// The record of the active key is damaged and a new key is made. What was claimed under the old one is known, for the secrets name their key.
#[tokio::test]
async fn a_text_under_a_key_with_a_damaged_record_is_known() {
    let ceg = CegBackend::open_in_memory().await.expect("a store");
    let old = ceg.rotate_master_key(None, me()).await.expect("a key");
    some(&ceg).await;
    damage(&ceg, &KEYS, KEYS.at(&[key_ref_of(&old)])).await;
    ceg.rotate_master_key(None, me()).await.expect("a key");
    assert!(claim(&ceg, "three").await);
    let again = ceg.store_detected_secret(detected(ID, "four"), me()).await;
    assert!(matches!(again, Ok(ClaimResult::AlreadyClaimed(_))));
    assert_eq!(uuids(&ceg).await.len(), 4);
}

/// Settings that cannot be read are an error, and never none: a text would go on unsearched. They can be written anew, and what could
/// not be read again is not written.
#[tokio::test]
async fn settings_that_cannot_be_read_are_not_none() {
    let ceg = CegBackend::open_in_memory().await.expect("a store");
    ceg.rotate_master_key(None, me()).await.expect("a key");
    some(&ceg).await;
    let set = async |new_config| {
        let updates = FilterUpdateRequest {
            config_id: "global".into(),
            new_config,
        };
        let set = ceg.update_filter_config(updates, me()).await;
        set.map(|set| set.new_version)
    };
    let mut deep = serde_json::json!(1);
    for _ in 0..200 {
        deep = serde_json::json!([deep]);
    }
    let refused = set(deep).await;
    assert!(matches!(refused, Err(SecretsError::InvalidArgument(_))));
    let held_now = ceg.get_filter_config().await.expect("the settings");
    assert_eq!(held_now.config_value, serde_json::json!({"patterns": []}));
    damage(&ceg, &FILTER, FILTER.at(&["global"])).await;
    let read = ceg.get_filter_config().await;
    assert!(matches!(read, Err(SecretsError::Backend(_))), "{read:?}");
    let text = ceg.process_incoming_text("one", "m", me()).await;
    assert!(matches!(text, Err(SecretsError::Backend(_))), "{text:?}");
    assert_eq!(set(serde_json::json!({})).await.expect("anew"), 1);
    assert_eq!(set(serde_json::json!({})).await.expect("set"), 2);
    // one that reads, and lacks its version
    let mut row = held(&ceg, &FILTER).await.remove(0);
    row.set("version", None::<i64>);
    put(&ceg, &FILTER, vec![row]).await;
    assert!(ceg.get_filter_config().await.is_err());
    assert_eq!(set(serde_json::json!({})).await.expect("anew"), 1);
}

/// What is read and then written is one step: no count, no version and no line of the log is lost where many call at one time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn calls_at_one_time_lose_nothing() {
    const EACH: usize = 20;
    let ceg = Arc::new(CegBackend::open_in_memory().await.expect("a store"));
    ceg.rotate_master_key(None, me()).await.expect("a key");
    let stored = ceg.store_secret("a".into(), "one".into(), me()).await;
    stored.expect("stored");
    let nobody = Uuid::new_v4().to_string();
    let mut callers = vec![];
    for _ in 0..4 {
        let (ceg, nobody) = (Arc::clone(&ceg), nobody.clone());
        callers.push(tokio::spawn(async move {
            for _ in 0..EACH {
                let read = ceg.retrieve_secret("a", me()).await.expect("read");
                assert_eq!(read.as_deref(), Some("one"));
                for _ in 0..5 {
                    assert!(!ceg.forget_secret(&nobody, me()).await.expect("none"));
                    let updates = FilterUpdateRequest {
                        config_id: "global".into(),
                        new_config: serde_json::json!({}),
                    };
                    ceg.update_filter_config(updates, me()).await.expect("set");
                }
            }
        }));
    }
    for caller in callers {
        caller.await.expect("all went through");
    }
    let row = held(&ceg, &SECRETS).await.remove(0);
    assert_eq!(row.int("access_count").expect("a number"), 4 * EACH as i64);
    let config = ceg.get_filter_config().await.expect("the settings");
    assert_eq!(config.version as usize, 4 * EACH * 5);
    let looks = ceg.get_access_logs(None, 9999).await.expect("the looks");
    assert_eq!(looks.len(), 2 + 4 * EACH * 6);
    assert_eq!(looks[0].log_id as usize, looks.len());
}

/// Looks are noted and dropped at one time, by more than one upkeep. Each look has had its own number.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn numbers_go_on_while_looks_are_dropped() {
    use crate::maintenance::ArchiveWindow;
    const EACH: usize = 400;
    let ceg = Arc::new(CegBackend::open_in_memory().await.expect("a store"));
    let nobody = Uuid::new_v4().to_string();
    let mut callers = vec![];
    for n in 0..4 {
        let (ceg, nobody) = (Arc::clone(&ceg), nobody.clone());
        callers.push(tokio::spawn(async move {
            for _ in 0..EACH {
                if n < 2 {
                    assert!(!ceg.forget_secret(&nobody, me()).await.expect("none"));
                } else {
                    let all = ArchiveWindow::Custom { seconds: 0 };
                    ceg.archive_expired(all).await.expect("the upkeep");
                }
            }
        }));
    }
    for caller in callers {
        caller.await.expect("all went through");
    }
    assert!(!ceg.forget_secret(&nobody, me()).await.expect("none"));
    let looks = ceg.get_access_logs(None, 1).await.expect("the looks");
    assert_eq!(looks[0].log_id as usize, 2 * EACH + 1);
}

/// The records of the keys are not read at one instant. Whoever asks for the active one while it changes hears one, and never none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn there_is_an_active_key_all_the_time() {
    let ceg = Arc::new(CegBackend::open_in_memory().await.expect("a store"));
    ceg.rotate_master_key(None, me()).await.expect("a key");
    let is_over = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut readers = vec![];
    for _ in 0..3 {
        let (ceg, is_over) = (Arc::clone(&ceg), Arc::clone(&is_over));
        readers.push(tokio::spawn(async move {
            while !is_over.load(std::sync::atomic::Ordering::SeqCst) {
                let key = active_now(&ceg, "a_look").await.expect("one");
                assert!(key.is_some(), "there is none");
            }
        }));
    }
    for _ in 0..150 {
        assert!(change(&*ceg).await.0);
    }
    is_over.store(true, std::sync::atomic::Ordering::SeqCst);
    for reader in readers {
        reader.await.expect("one each time");
    }
}

/// One record comes and another goes in the middle of the next walk over this space.
async fn meanwhile(
    ceg: &CegBackend,
    space: ceg_store::types::Space,
    table: &'static Table,
    (comes, goes): (Row, Row),
) {
    let at: Result<usize, SecretsError> = ceg
        .store("a_look", |store| Ok(std::ptr::from_ref(store) as usize))
        .await;
    let does = move |store: &CegStore| {
        let mut batch = Batch::default();
        table.put(store, &mut batch, &comes).expect("put");
        let goes = table.key_of(&goes).expect("a key");
        assert!(table.delete(store, &mut batch, &goes).expect("deleted"));
        batch.write(store).expect("written");
    };
    let does = (at.expect("a look"), space, Box::new(does) as Box<_>);
    MEANWHILE.lock().expect("no panic").push(does);
}

/// The newest secret of a name is forgotten when its place was read and its record was not, and another of that name is there from the same moment on.
/// So there is always an answer, and never none.
#[tokio::test]
async fn the_one_before_it_is_found_while_the_newest_goes() {
    let ceg = CegBackend::open_in_memory().await.expect("a store");
    ceg.rotate_master_key(None, me()).await.expect("a key");
    let stored = ceg.store_secret("a".into(), "one".into(), me()).await;
    stored.expect("stored");
    let goes = held(&ceg, &SECRETS).await.remove(0);
    let mut comes = goes.clone();
    comes.set("secret_uuid", Uuid::new_v4().to_string());
    meanwhile(&ceg, SECRETS.lists, &SECRETS, (comes, goes)).await;
    let read = ceg.retrieve_secret("a", me()).await.expect("a look");
    assert_eq!(read.as_deref(), Some("one"));
    let left: Result<usize, SecretsError> = ceg
        .store("a_look", |store| {
            let at = std::ptr::from_ref(store) as usize;
            let waits = MEANWHILE.lock().expect("no panic");
            Ok(waits.iter().filter(|(store, ..)| *store == at).count())
        })
        .await;
    assert_eq!(left.expect("a look"), 0, "nothing came between");
}

/// Many ask for the content master of a new store at one time, and hear the same. Many order new keys at one time, and one order is
/// carried out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_content_master_is_made_at_one_time() {
    use crate::federation::BlobError;
    let _one = ONE.lock().await;
    set_platform(Some(Arc::new(FakeHardwareStorage::not_hardware_backed())));
    for _ in 0..20 {
        let folder = tempfile::tempdir().expect("a folder");
        let ceg = Arc::new(CegBackend::open(folder.path()).await.expect("a store"));
        let asked: Vec<_> = (0..8)
            .map(|_| {
                let ceg = Arc::clone(&ceg);
                tokio::spawn(async move { ceg.load_or_init_content_master().await })
            })
            .collect();
        let mut masters = BTreeSet::new();
        for asked in asked {
            masters.insert(asked.await.expect("it ran").expect("the master"));
        }
        assert_eq!(masters.len(), 1);
        let gone: Result<(), SecretsError> = ceg
            .store("a_loss", |store| {
                let mut batch = Batch::default();
                for place in under(store, spaces::CONTENT_MASTER, &[])? {
                    batch.delete(spaces::CONTENT_MASTER, place);
                }
                Ok(batch.write(store)?)
            })
            .await;
        gone.expect("gone");
        drop(ceg);
        crate::store::ceg::lost::say(folder.path()).expect("written");
        let ceg = CegBackend::open_anew(folder.path()).await.expect("a store");
        let ceg = Arc::new(ceg);
        let orders: Vec<_> = (0..4)
            .map(|_| {
                let ceg = Arc::clone(&ceg);
                tokio::spawn(async move { ceg.make_new_content_keys().await })
            })
            .collect();
        let mut made = 0;
        for order in orders {
            match order.await.expect("it ran") {
                Ok(keys) => made += keys.len(),
                Err(e) => assert!(matches!(e, BlobError::InvalidArgument(_)), "{e}"),
            }
        }
        assert_eq!(made, 2);
    }
    set_platform(None);
}

/// Settings that many write at one time count each time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_writing_of_the_settings_counts() {
    const EACH: i32 = 500;
    let ceg = Arc::new(CegBackend::open_in_memory().await.expect("a store"));
    let mut writers = vec![];
    for _ in 0..4 {
        let ceg = Arc::clone(&ceg);
        writers.push(tokio::spawn(async move {
            for _ in 0..EACH {
                let updates = FilterUpdateRequest {
                    config_id: "global".into(),
                    new_config: serde_json::json!({}),
                };
                ceg.update_filter_config(updates, me()).await.expect("set");
            }
        }));
    }
    for writer in writers {
        writer.await.expect("all went through");
    }
    let config = ceg.get_filter_config().await.expect("the settings");
    assert_eq!(config.version, 4 * EACH);
}

/// **A secret that cannot be read is no dead end**: a change of the key names it, that name forgets it, and then the change goes through.
#[tokio::test]
async fn what_a_key_change_names_can_be_forgotten_by_that_name() {
    let ceg = CegBackend::open_in_memory().await.expect("a store");
    let old = ceg.rotate_master_key(None, me()).await.expect("a key");
    some(&ceg).await;
    let lost = of_name(&ceg, "a name").await.remove(0);
    let key = SECRETS.at(&[&lost]);
    damage(&ceg, &SECRETS, key.clone()).await;
    let new = ceg.rotate_master_key(None, me()).await.expect("a key");
    let done = ceg.reencrypt_all(new.clone(), me()).await;
    let named = done.expect("an answer").failures.remove(0);
    assert_eq!(active_keys(&ceg).await, [key_ref_of(&old)]);

    // the name of one that can be read is refused, and nothing is done or noted
    let looks = held(&ceg, &LOOKS).await.len();
    let readable = hex::encode(SECRETS.at(&[ID]));
    for no_name in [readable.as_str(), &named[1..], &named[2..]] {
        let refused = ceg.forget_secret(no_name, me()).await;
        assert!(matches!(refused, Err(SecretsError::InvalidArgument(_))));
    }
    assert_eq!(held(&ceg, &LOOKS).await.len(), looks);
    assert_eq!(texts(&ceg).await, set_of(&["one", "three", "four"]));

    assert!(ceg.forget_secret(&named, me()).await.expect("forgotten"));
    let look = ceg
        .get_access_logs(None, 1)
        .await
        .expect("the looks")
        .remove(0);
    assert_eq!((look.operation, look.success), (AccessOp::Forget, true));
    assert_eq!((look.accessor, look.secret_uuid), (me(), None));
    assert!(look.purpose.expect("its name").contains(&named));
    // neither the record nor a place of it is left
    let left: Result<usize, SecretsError> = ceg
        .store("a_look", move |store| {
            let mut left = under(store, SECRETS.lists, &[])?;
            left.extend(under(store, SECRETS.rows, &[])?);
            Ok(left.iter().filter(|at| at.ends_with(&key)).count())
        })
        .await;
    assert_eq!(left.expect("a look"), 0);
    let read = ceg.retrieve_secret("a name", me()).await.expect("read");
    assert_eq!(read.as_deref(), Some("one"));
    // it is gone, and was not there a second time
    assert!(!ceg.forget_secret(&named, me()).await.expect("none"));

    let done = ceg.reencrypt_all(new.clone(), me()).await.expect("changed");
    assert_eq!((done.success, done.failures.len()), (true, 0));
    assert_eq!(active_keys(&ceg).await, [key_ref_of(&new)]);
    let keys = held(&ceg, &KEYS).await;
    let put_away = keys
        .iter()
        .find(|k| text_of(k, "key_ref") == key_ref_of(&old));
    assert!(put_away
        .expect("the old key")
        .cell("deactivated_at")
        .is_some());
    assert_eq!(texts(&ceg).await, set_of(&["one", "three", "four"]));
}

/// One record at the front of a list and one at its end, with many between: a writer puts the one and then takes the other away, over and
/// over, so that one of the two is there at each moment. Whoever lists sees one of them each time, and all that are between.
async fn one_of_two_is_always_seen<F>(
    table: &'static Table,
    (front, back): (Row, Row),
    look: impl Fn(Arc<CegBackend>) -> F + Clone + Send + 'static,
    ceg: Arc<CegBackend>,
    between: usize,
    rounds: usize,
) where
    F: Future<Output = usize> + Send + 'static,
{
    put(&ceg, table, vec![front.clone()]).await;
    let is_over = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut readers = vec![];
    for _ in 0..3 {
        let (ceg, is_over, look) = (Arc::clone(&ceg), Arc::clone(&is_over), look.clone());
        readers.push(tokio::spawn(async move {
            while !is_over.load(std::sync::atomic::Ordering::SeqCst) {
                let seen = look(Arc::clone(&ceg)).await;
                assert!((between + 1..=between + 2).contains(&seen), "{seen}");
            }
        }));
    }
    for _ in 0..rounds {
        for (comes, goes) in [(&back, &front), (&front, &back)] {
            put(&ceg, table, vec![comes.clone()]).await;
            let key = table.key_of(goes).expect("its key");
            let gone: Result<(), SecretsError> = ceg
                .statements("a_forget", move |s| {
                    let (store, _alone) = (s.store, s.lock());
                    let mut batch = Batch::default();
                    assert!(table.delete(store, &mut batch, &key)?);
                    Ok(batch.write(store)?)
                })
                .await;
            gone.expect("gone");
        }
    }
    is_over.store(true, std::sync::atomic::Ordering::SeqCst);
    for reader in readers {
        reader.await.expect("one of them each time");
    }
}

const BETWEEN: i64 = 600;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_list_of_secrets_is_of_one_moment() {
    let ceg = Arc::new(CegBackend::open_in_memory().await.expect("a store"));
    let secret = |minute: i64| {
        let mut row = new_row(Uuid::new_v4(), "a", Sensitivity::Low, "p");
        let at = now() + chrono::Duration::minutes(minute);
        set_sealed(
            &mut row,
            Sealed {
                ciphertext: vec![1; 32],
                salt: vec![2; 16],
                nonce: vec![3; 12],
            },
            "no key",
        );
        row.set("created_at", filled_in(at));
        row
    };
    put(&ceg, &SECRETS, (1..=BETWEEN).map(secret).collect()).await;
    let look = |ceg: Arc<CegBackend>| async move {
        let all = ceg.list_stored_secrets(9999, Default::default()).await;
        all.expect("a list").len()
    };
    let ends = (secret(BETWEEN + 1), secret(0));
    one_of_two_is_always_seen(&SECRETS, ends, look, ceg, BETWEEN as usize, 400).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_list_of_looks_is_of_one_moment() {
    let ceg = Arc::new(CegBackend::open_in_memory().await.expect("a store"));
    let look_at = |n: i64| {
        let mut row = Row::default();
        row.set("log_id", n)
            .set("accessor", "me")
            .set("operation", "forget")
            .set("success", true)
            .set("created_at", filled_in(now()));
        row
    };
    put(&ceg, &LOOKS, (2..BETWEEN + 2).map(look_at).collect()).await;
    let look = |ceg: Arc<CegBackend>| async move {
        let all = ceg.get_access_logs(None, 9999).await;
        all.expect("the looks").len()
    };
    let ends = (look_at(BETWEEN + 2), look_at(1));
    one_of_two_is_always_seen(&LOOKS, ends, look, ceg, BETWEEN as usize, 400).await;
}

/// The statistics count the records in the order of their keys, so here the two ends are the first and the last of those.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_statistics_are_of_one_moment() {
    let ceg = Arc::new(CegBackend::open_in_memory().await.expect("a store"));
    let mut rows: Vec<Row> = (0..BETWEEN + 2)
        .map(|_| {
            let mut row = new_row(Uuid::new_v4(), "a", Sensitivity::Low, "p");
            row.set("created_at", filled_in(now()));
            row
        })
        .collect();
    rows.sort_by_key(|row| SECRETS.key_of(row).expect("its key"));
    let ends = (rows.remove(0), rows.pop().expect("the last"));
    put(&ceg, &SECRETS, rows).await;
    let look = |ceg: Arc<CegBackend>| async move {
        let stats = ceg.get_service_stats().await.expect("the statistics");
        stats.total_secrets as usize
    };
    one_of_two_is_always_seen(&SECRETS, ends, look, ceg, BETWEEN as usize, 400).await;
}

/// A record that cannot be read hides no other from who looks at the lists and the statistics, and each such answer is counted. What
/// decides gives the error.
#[tokio::test]
async fn what_a_list_lacks_is_counted() {
    let ceg = CegBackend::open_in_memory().await.expect("a store");
    ceg.rotate_master_key(None, me()).await.expect("a key");
    some(&ceg).await;
    assert!(change(&ceg).await.0);
    let other = FilterUpdateRequest {
        config_id: "other".into(),
        new_config: serde_json::json!({"patterns": []}),
    };
    ceg.update_filter_config(other, me()).await.expect("set");
    let given = |read| ceg.absence().given(read);
    let stats = ceg.get_service_stats().await.expect("the statistics");
    assert_eq!((stats.active_filters, stats.rotation_count), (2, 1));
    let looks = ceg.get_access_logs(None, 999).await.expect("the looks");
    assert_eq!(uuids(&ceg).await.len(), 4);
    let reads = [
        "list_stored_secrets",
        "get_access_logs",
        "get_service_stats",
    ];
    assert_eq!(reads.map(given), [0; 3]);

    let newest = of_name(&ceg, "a name").await.remove(0);
    damage(&ceg, &SECRETS, SECRETS.at(&[&newest])).await;
    assert_eq!(uuids(&ceg).await.len(), 3);
    damage(&ceg, &LOOKS, LOOKS.at_number(looks[2].log_id)).await;
    let now = ceg.get_access_logs(None, 999).await.expect("the looks");
    assert_eq!(now.len(), looks.len() - 1);
    damage(&ceg, &FILTER, FILTER.at(&["other"])).await;
    let now = ceg.get_service_stats().await.expect("the statistics");
    assert_eq!((now.active_filters, now.total_secrets), (1, 4));
    assert_eq!(now.master_key, MasterKeyState::Usable);
    assert_eq!(reads.map(given), [1; 3]);
    let keys = held(&ceg, &KEYS).await;
    let put_away = keys.iter().find(|key| !is_active(key)).expect("the old");
    damage(&ceg, &KEYS, KEYS.key_of(put_away).expect("its key")).await;
    let now = ceg.get_service_stats().await.expect("the statistics");
    assert_eq!(now.rotation_count, 0);
    assert_eq!(given("get_service_stats"), 3);
    let read = ceg.retrieve_secret("a name", me()).await;
    assert!(matches!(read, Err(SecretsError::Backend(_))), "{read:?}");
}

/// Take away the record with this key, or its places, by hand. How many facts went.
async fn lose(ceg: &CegBackend, table: &'static Table, key: Vec<u8>, record: bool) -> usize {
    let gone: Result<usize, SecretsError> = ceg
        .store("a_loss", move |store| {
            let mut batch = Batch::default();
            let keys = match record {
                true => vec![key],
                false => places_left(store, &key)?,
            };
            let space = if record { table.rows } else { table.lists };
            for key in &keys {
                batch.delete(space, key.clone());
            }
            batch.write(store)?;
            Ok(keys.len())
        })
        .await;
    gone.expect("gone")
}

/// How many places have the key of this secret behind them.
async fn places_of(ceg: &CegBackend, uuid: &str) -> usize {
    let key = SECRETS.at(&[uuid]);
    let places: Result<usize, SecretsError> = ceg
        .store("a_look", move |store| Ok(places_left(store, &key)?.len()))
        .await;
    places.expect("a look")
}

/// The same folder opened again, and it says that it lost facts.
async fn opened_after_a_loss(ceg: CegBackend, folder: &std::path::Path) -> CegBackend {
    drop(ceg);
    crate::store::ceg::lost::say(folder).expect("written");
    let ceg = CegBackend::open_anew(folder).await.expect("a store");
    assert!(!ceg.absence().sure());
    ceg
}

async fn key_row(ceg: &CegBackend, key: &MasterKeyRef) -> Row {
    let keys = held(ceg, &KEYS).await;
    let is = |row: &Row| text_of(row, "key_ref") == key_ref_of(key);
    keys.into_iter().find(is).expect("its record")
}

/// Every secret is under the one active key, and another can be stored and read.
async fn is_in_order(ceg: &CegBackend, active: Option<&MasterKeyRef>) {
    let keys = active_keys(ceg).await;
    assert_eq!(keys.len(), 1, "{keys:?}");
    assert!(active.is_none_or(|active| key_ref_of(active) == keys[0]));
    for row in held(ceg, &SECRETS).await {
        assert_eq!(text_of(&row, "encryption_key_ref"), keys[0]);
    }
    let stored = ceg.store_secret("x".into(), "x".into(), me()).await;
    stored.expect("stored");
    let read = ceg.retrieve_secret("x", me()).await.expect("read");
    assert_eq!(read.as_deref(), Some("x"));
}

/// Two keys wait, and each has its change, in any order; then back to the first. The key that waits goes on waiting, and the one that is
/// changed to is the active one, without a word of having been put away.
#[tokio::test]
async fn after_each_change_there_is_one_active_key() {
    for turned in [false, true] {
        let ceg = CegBackend::open_in_memory().await.expect("a store");
        let first = ceg.rotate_master_key(None, me()).await.expect("a key");
        let stored = ceg.store_secret("a".into(), "one".into(), me()).await;
        stored.expect("stored");
        let mut keys = [
            ceg.rotate_master_key(None, me()).await.expect("a key"),
            ceg.rotate_master_key(None, me()).await.expect("a key"),
        ];
        if turned {
            keys.reverse();
        }
        let [a, b] = keys;
        let done = ceg.reencrypt_all(a.clone(), me()).await.expect("changed");
        assert!(done.success);
        is_in_order(&ceg, Some(&a)).await;
        let waits = key_row(&ceg, &b).await;
        let columns = ["activated_at", "deactivated_at", "rotated_to"];
        assert!(columns.iter().all(|column| waits.cell(column).is_none()));
        for to in [&b, &first, &a] {
            let done = ceg.reencrypt_all(to.clone(), me()).await.expect("changed");
            assert!(done.success);
            is_in_order(&ceg, Some(to)).await;
            let row = key_row(&ceg, to).await;
            assert!(row.cell("activated_at").is_some());
            assert!(columns[1..].iter().all(|column| row.cell(column).is_none()));
        }
        let put_away = key_row(&ceg, &first).await;
        assert!(put_away.cell("deactivated_at").is_some());
        assert_eq!(text_of(&put_away, "rotated_to"), key_ref_of(&a));
        let stats = ceg.get_service_stats().await.expect("the statistics");
        assert_eq!(stats.rotation_count, 2);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_changes_at_one_time_leave_one_active_key() {
    for _ in 0..10 {
        let ceg = Arc::new(CegBackend::open_in_memory().await.expect("a store"));
        ceg.rotate_master_key(None, me()).await.expect("a key");
        let stored = ceg.store_secret("a".into(), "one".into(), me()).await;
        stored.expect("stored");
        let calls: Vec<_> = (0..2)
            .map(|_| {
                let ceg = Arc::clone(&ceg);
                tokio::spawn(async move { change(&*ceg).await })
            })
            .collect();
        for call in calls {
            assert!(call.await.expect("it ran").0);
        }
        is_in_order(&ceg, None).await;
    }
}

/// Many make the first key at one time. One is the active one, and the others wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_many_first_keys_one_is_active() {
    for _ in 0..200 {
        let ceg = Arc::new(CegBackend::open_in_memory().await.expect("a store"));
        let start = Arc::new(tokio::sync::Barrier::new(4));
        let calls: Vec<_> = (0..4)
            .map(|_| {
                let (ceg, start) = (Arc::clone(&ceg), Arc::clone(&start));
                tokio::spawn(async move {
                    start.wait().await;
                    ceg.rotate_master_key(None, me()).await
                })
            })
            .collect();
        for call in calls {
            call.await.expect("it ran").expect("a key");
        }
        assert_eq!(active_keys(&ceg).await.len(), 1);
    }
}

/// A secret that stands in no list is no less there: a change of the key takes it along, and it stands in the lists again.
#[tokio::test]
async fn a_change_takes_what_stands_in_no_list() {
    let ceg = CegBackend::open_in_memory().await.expect("a store");
    ceg.rotate_master_key(None, me()).await.expect("a key");
    some(&ceg).await;
    let places = places_of(&ceg, ID).await;
    assert_eq!(lose(&ceg, &SECRETS, SECRETS.at(&[ID]), false).await, places);
    assert!(places > 5 && !uuids(&ceg).await.contains(&ID.to_owned()));
    let old = held(&ceg, &KEYS).await;
    assert_eq!(change(&ceg).await, (true, 4, vec![]));
    forgotten_by_the_process(&old);
    assert_eq!(places_of(&ceg, ID).await, places);
    assert_eq!(texts(&ceg).await, set_of(&["one", "two", "three", "four"]));
    is_in_order(&ceg, None).await;
}

/// The same where the store says that it lost facts: its next open puts the lists right, and the note of each change of the key says that
/// one may be missing which nobody can name. The answer names only what can be forgotten.
#[tokio::test]
async fn after_a_loss_the_lists_are_right_and_a_change_says_it() {
    let _one = ONE.lock().await;
    let _platform = Platform::new();
    let folder = tempfile::tempdir().expect("a folder");
    let ceg = CegBackend::open(folder.path()).await.expect("a store");
    // the seed is there, so the way to a sealed key is open
    ceg.migrate_to_hardware_key(me()).await.expect("sealed");
    some(&ceg).await;
    let lost = of_name(&ceg, "claimed").await.remove(0);
    let places = places_of(&ceg, ID).await;
    lose(&ceg, &SECRETS, SECRETS.at(&[ID]), false).await;
    lose(&ceg, &SECRETS, SECRETS.at(&[&lost]), true).await;
    assert!(places_of(&ceg, &lost).await > 0);
    let ceg = opened_after_a_loss(ceg, folder.path()).await;
    assert_eq!(places_of(&ceg, ID).await, places);
    assert_eq!(places_of(&ceg, &lost).await, 0);
    assert_eq!(texts(&ceg).await, set_of(&["one", "two", "four"]));

    assert_eq!(change(&ceg).await, (true, 3, vec![]));
    ceg.migrate_to_hardware_key(me()).await.expect("sealed");
    let looks = ceg.get_access_logs(None, 999).await.expect("the looks");
    let of_it = looks
        .iter()
        .filter(|look| look.error.as_deref() == Some(SOME_LOST));
    assert_eq!(of_it.count(), 2);
    for read in ["reencrypt_all", "migrate_to_hardware_key"] {
        assert_eq!(ceg.absence().given(read), 1, "{read}");
    }
    is_in_order(&ceg, None).await;
}

/// The record of a secret is lost and its places are left. Whoever asks for its name hears of the one before it, and to forget it takes the
/// places away.
#[tokio::test]
async fn places_without_their_record_are_passed_once() {
    let ceg = CegBackend::open_in_memory().await.expect("a store");
    ceg.rotate_master_key(None, me()).await.expect("a key");
    some(&ceg).await;
    let newest = of_name(&ceg, "a name").await.remove(0);
    lose(&ceg, &SECRETS, SECRETS.at(&[&newest]), true).await;
    let read = ceg.retrieve_secret("a name", me()).await.expect("read");
    assert_eq!(read.as_deref(), Some("one"));
    assert_eq!(uuids(&ceg).await.len(), 3);
    assert!(places_of(&ceg, &newest).await > 0);
    assert!(!ceg.forget_secret(&newest, me()).await.expect("none"));
    assert_eq!(places_of(&ceg, &newest).await, 0);
    // the last of its name
    let last = of_name(&ceg, "a name").await.remove(0);
    lose(&ceg, &SECRETS, SECRETS.at(&[&last]), true).await;
    let read = ceg.retrieve_secret("a name", me()).await.expect("read");
    assert_eq!(read, None);
}

/// A secret is given again under the id of one whose record is lost: it stands in the lists once.
#[tokio::test]
async fn what_is_stored_over_old_places_is_listed_once() {
    let folder = tempfile::tempdir().expect("a folder");
    let ceg = CegBackend::open(folder.path()).await.expect("a store");
    ceg.rotate_master_key(None, me()).await.expect("a key");
    some(&ceg).await;
    let ceg = opened_after_a_loss(ceg, folder.path()).await;
    let places = places_of(&ceg, ID).await;
    lose(&ceg, &SECRETS, SECRETS.at(&[ID]), true).await;
    let again = ceg.store_detected_secret(detected(ID, "other"), me()).await;
    assert!(matches!(again, Ok(ClaimResult::Stored(_))), "{again:?}");
    assert_eq!(places_of(&ceg, ID).await, places);
    assert_eq!(uuids(&ceg).await.len(), 4);
}

/// As many places without a look as go in one commit: the upkeep comes to its end, and takes them away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_upkeep_ends_where_looks_are_lost() {
    use crate::maintenance::ArchiveWindow;
    let ceg = CegBackend::open_in_memory().await.expect("a store");
    let count = async || {
        let n: Result<usize, SecretsError> = ceg
            .store("a_look", |store| {
                let places = under(store, LOOKS.lists, &[])?;
                // one is no place, but the highest number that was given
                Ok(places.iter().filter(|place| place.len() > 8).count())
            })
            .await;
        n.expect("a count")
    };
    let made: Result<(), SecretsError> = ceg
        .store("a_loss", |store| {
            let mut batch = Batch::default();
            for n in 0..AT_ONCE as i64 {
                let at = up(in_order("2026-01-01 00:00:00.000").expect("a time"));
                for list in [
                    &[BY_TIME][..],
                    &[MATCHES],
                    &[ALL_LOOKS],
                    &of(AT_SECRET, b"it"),
                ] {
                    let place = [list, &at, &number(n + 1)].concat();
                    batch.put(LOOKS.lists, place, vec![]);
                }
            }
            Ok(batch.write(store)?)
        })
        .await;
    made.expect("made");
    assert_eq!(count().await, 4 * AT_ONCE);
    let upkeep = ceg.archive_expired(ArchiveWindow::SubstrateDefault);
    let done = tokio::time::timeout(std::time::Duration::from_secs(30), upkeep).await;
    let done = done.expect("it ends").expect("the upkeep");
    assert_eq!(done.per_module["secrets_access_log"], 0);
    assert_eq!(count().await, 0);
}

/// The record of a key that was put away is damaged. As long as something may be under that key no seed is made, and the error says why. After a
/// change that left nothing behind the record goes, and the way to a sealed key is open.
#[tokio::test]
async fn a_damaged_record_of_an_old_key_goes_with_the_next_change() {
    let _one = ONE.lock().await;
    let platform = Platform::new();
    let ceg = CegBackend::open_in_memory().await.expect("a store");
    let old = ceg.rotate_master_key(None, me()).await.expect("a key");
    some(&ceg).await;
    assert!(change(&ceg).await.0);
    damage(&ceg, &KEYS, KEYS.at(&[key_ref_of(&old)])).await;
    let sealed = ceg.migrate_to_hardware_key(me()).await;
    let said = sealed.expect_err("no seed").to_string();
    assert!(
        said.contains("the record of a master key is damaged"),
        "{said}"
    );
    let damaged = async || {
        let keys: Result<usize, SecretsError> =
            ceg.store("a_look", |store| Ok(keys(store)?.1.len())).await;
        keys.expect("the keys")
    };
    // one secret does not open, so it stays under its key, and nothing is known of the damaged one
    let id = SECRETS.at(&[ID]);
    let whole = held(&ceg, &SECRETS).await;
    let whole = whole.iter().find(|r| text_of(r, "secret_uuid") == ID);
    let whole = whole.expect("it").clone();
    damage(&ceg, &SECRETS, id).await;
    assert!(!change(&ceg).await.0);
    assert_eq!((damaged().await, platform.made()), (1, 0));
    put(&ceg, &SECRETS, vec![whole]).await;
    assert_eq!(change(&ceg).await, (true, 4, vec![]));
    assert_eq!(damaged().await, 0);
    let looks = ceg.get_access_logs(None, 2).await.expect("the looks");
    let of_it = (
        looks[0].operation,
        looks[0].success,
        looks[0].error.as_deref(),
    );
    let went = "1 damaged record of a master key was deleted";
    assert_eq!(of_it, (AccessOp::Reencrypt, true, Some(went)));
    ceg.migrate_to_hardware_key(me()).await.expect("sealed");
    assert_eq!(platform.made(), 1);
    assert_eq!(texts(&ceg).await.len(), 4);
}

/// After a change the old key does not tell what a text is, and the text is known again. So it is where a change left another secret behind, and
/// then this one is under a key that waits.
#[tokio::test]
async fn a_text_is_known_again_after_a_change_and_not_by_the_old_key() {
    let ceg = CegBackend::open_in_memory().await.expect("a store");
    let old = ceg.rotate_master_key(None, me()).await.expect("a key");
    assert!(!claim(&ceg, "1234").await);
    some(&ceg).await;
    let key = SECRETS.at(&[&of_name(&ceg, "d").await.remove(0)]);
    let hmac_of = async || {
        let key = key.clone();
        let row: Result<Option<Row>, SecretsError> = ceg
            .store("a_look", move |store| Ok(SECRETS.get(store, &key)?))
            .await;
        let row = row.expect("a look").expect("it");
        row.bytes("content_hmac").expect("its HMAC").to_vec()
    };
    let with = |key: &MasterKeyRef| {
        let key = software_keys_get(key_ref_of(key)).expect("its bytes");
        content_hmac(&key, "1234")
    };
    assert_eq!(hmac_of().await, with(&old));
    for left_behind in [false, true] {
        if left_behind {
            damage(&ceg, &SECRETS, SECRETS.at(&[ID])).await;
        }
        let new = ceg.rotate_master_key(None, me()).await.expect("a key");
        let done = ceg.reencrypt_all(new.clone(), me()).await;
        assert_eq!(done.expect("an answer").success, !left_behind);
        assert_eq!(hmac_of().await, with(&new));
        assert!(claim(&ceg, "1234").await && claim(&ceg, "three").await);
    }
    // one that is there twice, as SQLite's store left it: the older one is the answer
    let twice = held(&ceg_with_a_text_twice().await, &SECRETS).await;
    assert_eq!(twice.len(), 2);
}

/// A store of SQLite in which a text was claimed before and after a change, moved and changed here.
async fn ceg_with_a_text_twice() -> CegBackend {
    // AT-THE-CUT
    let (store, secrets) = sqlite().await;
    let key = |n: u8| secrets.rotate_master_key(Some(vec![n; 32]), me());
    key(1).await.expect("a key");
    some(&secrets).await;
    for uuid in uuids(&secrets).await {
        secrets.forget_secret(&uuid, me()).await.expect("forgotten");
    }
    assert!(!claim(&secrets, "twice").await);
    let done = secrets
        .reencrypt_all(key(2).await.expect("a key"), me())
        .await;
    assert!(done.expect("changed").success);
    assert!(!claim(&secrets, "twice").await);
    let left = Left::new(&store); // AT-THE-CUT, to here
    let left = of_sqlite("with_a_text_twice", &left);
    left.gives_its_keys();
    let ceg = with_rows(&left).await;
    assert!(change(&ceg).await.0);
    let older = uuids(&ceg).await.remove(1);
    for _ in 0..3 {
        let again = ceg.try_claim_secret("twice", "d", Sensitivity::Low, vec![], me());
        let again = again.await.expect("claimed");
        assert!(matches!(&again, ClaimResult::AlreadyClaimed(r) if r.uuid == older));
    }
    ceg
}

/// A text is claimed while one change after the other takes its secret under another key and leaves a damaged one behind. It is known each time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_text_is_known_while_it_goes_under_another_key() {
    let ceg = Arc::new(CegBackend::open_in_memory().await.expect("a store"));
    ceg.rotate_master_key(None, me()).await.expect("a key");
    some(&*ceg).await;
    damage(&ceg, &SECRETS, SECRETS.at(&[ID])).await;
    let is_over = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut readers = vec![];
    for _ in 0..3 {
        let (ceg, is_over) = (Arc::clone(&ceg), Arc::clone(&is_over));
        readers.push(tokio::spawn(async move {
            while !is_over.load(std::sync::atomic::Ordering::SeqCst) {
                assert!(claim(&*ceg, "three").await, "it was there");
            }
        }));
    }
    for _ in 0..12 {
        assert!(!change(&*ceg).await.0);
    }
    is_over.store(true, std::sync::atomic::Ordering::SeqCst);
    for reader in readers {
        reader.await.expect("known each time");
    }
}

/// Between the sealing for a change and its commit a secret is forgotten, and its id has another text. That one goes under the new key, and
/// not the one that was forgotten.
#[tokio::test]
async fn an_id_that_has_another_text_during_a_change_keeps_it() {
    let ceg = CegBackend::open_in_memory().await.expect("a store");
    ceg.rotate_master_key(None, me()).await.expect("a key");
    some(&ceg).await;
    let new = ceg.rotate_master_key(None, me()).await.expect("a key");
    let to = key_ref_of(&new).to_owned();
    let bytes = software_keys_get(&to).expect("its bytes");
    let found = |anew: Anew| {
        let absence = ceg.absence();
        let bytes = bytes.clone();
        ceg.store("a_look", move |store| {
            let (found, mut anew) = (not_yet_anew(store, &absence, &anew)?, anew);
            let n = found.len();
            seal_anew(found, &bytes, &mut anew)?;
            Ok::<_, Failed<SecretsError>>((n, anew))
        })
    };
    let (n, anew) = found(Anew::new()).await.expect("sealed");
    assert_eq!(n, 4);
    assert!(ceg.forget_secret(ID, me()).await.expect("forgotten"));
    let other = ceg.store_detected_secret(detected(ID, "other"), me()).await;
    assert!(matches!(other, Ok(ClaimResult::Stored(_))));
    let (n, mut anew) = found(anew).await.expect("sealed");
    let done: Result<_, SecretsError> = ceg
        .statements("a_change", move |s| {
            let (store, _alone) = (s.store, s.lock());
            change_key(store, &to, None, "me", &mut anew, false)
        })
        .await;
    assert_eq!(done.expect("changed"), (4, vec![]));
    let said = ceg.recall_secret(ID, "why".into(), me(), true).await;
    let said = said.expect("recalled").expect("an answer").value;
    assert_eq!(said.as_deref(), Some("other"));
    assert_eq!(n, 1);
}

/// The record of the active key was lost. A store that says so does not answer "there is none", for a host begins anew then.
#[tokio::test]
async fn after_a_loss_no_active_key_is_not_none() {
    let folder = tempfile::tempdir().expect("a folder");
    let ceg = CegBackend::open(folder.path()).await.expect("a store");
    let stats = ceg.get_service_stats().await.expect("the statistics");
    assert_eq!(stats.master_key, MasterKeyState::None);
    let key = ceg.rotate_master_key(None, me()).await.expect("a key");
    lose(&ceg, &KEYS, KEYS.at(&[key_ref_of(&key)]), true).await;
    let ceg = opened_after_a_loss(ceg, folder.path()).await;
    let stats = ceg.get_service_stats().await.expect("the statistics");
    assert_eq!(stats.master_key, MasterKeyState::Unknown);
    let stored = ceg.store_secret("a".into(), "one".into(), me()).await;
    assert!(
        matches!(stored, Err(SecretsError::Backend(_))),
        "{stored:?}"
    );
}

/// The record of a sealed key was lost. What is under it opens with the seed.
#[tokio::test]
async fn after_a_loss_a_key_without_a_record_is_looked_for_as_a_sealed_one() {
    let _one = ONE.lock().await;
    let _platform = Platform::new();
    let folder = tempfile::tempdir().expect("a folder");
    let ceg = CegBackend::open(folder.path()).await.expect("a store");
    let sealed = ceg.migrate_to_hardware_key(me()).await.expect("sealed");
    let stored = ceg.store_secret("a".into(), "one".into(), me()).await;
    stored.expect("stored");
    lose(&ceg, &KEYS, KEYS.at(&[key_ref_of(&sealed)]), true).await;
    let ceg = opened_after_a_loss(ceg, folder.path()).await;
    software_keys_remove(key_ref_of(&sealed));
    let read = ceg.retrieve_secret("a", me()).await.expect("read");
    assert_eq!(read.as_deref(), Some("one"));
}

/// A store that lost facts makes no seed, for what was lost may have been under one. Without the loss it makes one.
#[tokio::test]
async fn after_a_loss_no_seed_is_made() {
    let _one = ONE.lock().await;
    let platform = Platform::new();
    for lost in [true, false] {
        let folder = tempfile::tempdir().expect("a folder");
        let mut ceg = CegBackend::open(folder.path()).await.expect("a store");
        ceg.rotate_master_key(None, me()).await.expect("a key");
        if lost {
            ceg = opened_after_a_loss(ceg, folder.path()).await;
        }
        let sealed = ceg.migrate_to_hardware_key(me()).await;
        assert_eq!(platform.made(), usize::from(!lost));
        match sealed {
            Ok(_) => assert!(!lost),
            Err(SecretsError::HardwareKeyUnavailable(said)) => {
                assert!(lost && said.contains("this store lost records"), "{said}");
            }
            Err(other) => panic!("{other:?}"),
        }
    }
}

/// Secrets of one name and one moment come in the order in which SQLite gives them, moved or stored here.
#[tokio::test]
async fn secrets_of_one_moment_come_in_the_order_of_storing() {
    const MOMENT: &str = "2027-01-01 00:00:00.000";
    // AT-THE-CUT
    let (store, secrets) = sqlite().await;
    let key = secrets.rotate_master_key(Some(vec![1; 32]), me()).await;
    key.expect("a key"); // AT-THE-CUT, to here
    let ceg = CegBackend::open_in_memory().await.expect("a store");
    ceg.rotate_master_key(None, me()).await.expect("a key");
    async fn store_some(s: &impl SecretsService) {
        let mut all = vec![];
        for n in 0..8 {
            let uuid = Uuid::new_v4().to_string();
            s.store_detected_secret(detected(&uuid, &format!("{n}")), me())
                .await
                .expect("stored");
            all.push(uuid);
        }
        // numbers go on behind the highest one
        for uuid in [&all[4], &all[7]] {
            assert!(s.forget_secret(uuid, me()).await.expect("forgotten"));
        }
        let uuid = Uuid::new_v4().to_string();
        let last = s.store_detected_secret(detected(&uuid, "8"), me()).await;
        last.expect("stored");
    }
    store_some(&ceg).await;
    store_some(&secrets).await; // AT-THE-CUT
    {
        let conn = store.conn_handle();
        let conn = conn.lock();
        let sql = "UPDATE cirislens_secrets_secrets SET created_at = ?1";
        conn.execute(sql, [MOMENT]).expect("one moment");
    } // AT-THE-CUT, to here
    let mut rows = held(&ceg, &SECRETS).await;
    for row in &mut rows {
        row.set("created_at", MOMENT);
    }
    put(&ceg, &SECRETS, rows).await;
    let moved = CegBackend::open_in_memory().await.expect("a store");
    let left = of_sqlite("of_one_moment", &Left::new(&store)); // AT-THE-CUT: the second
    left.gives_its_keys();
    for table in [&SECRETS, &KEYS] {
        put(&moved, table, left.of(table)).await;
    }
    /// What the secrets of each list say, in its order, and what the name says.
    async fn said(s: &impl SecretsService) -> Vec<Vec<String>> {
        let filters = [
            SecretsListFilter::default(),
            SecretsListFilter {
                sensitivity: Some(Sensitivity::High),
                ..Default::default()
            },
            SecretsListFilter {
                pattern: Some("regex:one".into()),
                ..Default::default()
            },
            SecretsListFilter {
                source_message_id: Some("message-1".into()),
                ..Default::default()
            },
        ];
        let mut all = vec![];
        for filter in filters {
            let mut texts = vec![];
            let list = s.list_stored_secrets(99, filter).await.expect("a list");
            for r in list {
                let said = s.recall_secret(&r.uuid, "why".into(), me(), true).await;
                let said = said.expect("recalled").expect("an answer");
                texts.extend(said.value);
            }
            all.push(texts);
        }
        let read = s.retrieve_secret("what it is", me()).await.expect("read");
        all.push(read.into_iter().collect());
        all
    }
    // Habits of SQLite's, which has no order for them but that of its indexes: of one moment the last that was stored comes first in the list of
    // all, and the first that was stored in a list with a filter and for the name.
    let list: Vec<_> = ["0", "1", "2", "3", "5", "6", "8"]
        .map(str::to_owned)
        .into();
    let mut wanted = vec![list; 4];
    wanted[0].reverse();
    wanted.push(vec!["0".to_owned()]);
    assert_eq!(said(&secrets).await, wanted); // AT-THE-CUT
    assert_eq!(said(&moved).await, wanted);
    assert_eq!(said(&ceg).await, wanted);
}

/// A store that does not answer is an error, and not a "no".
#[cfg(feature = "ceg-under-test")]
#[tokio::test]
async fn a_store_that_cannot_be_read_is_not_said_to_be_without_a_key() {
    let ceg = CegBackend::open_in_memory().await.expect("a store");
    assert!(!ceg.is_healthy().await.expect("an answer"));
    ceg.rotate_master_key(None, me()).await.expect("a key");
    assert!(ceg.is_healthy().await.expect("an answer"));
    ceg.for_tests().fails("is_healthy");
    assert!(ceg.is_healthy().await.is_err());
    ceg.for_tests().works_again();
    assert!(ceg.is_healthy().await.expect("an answer"));
}

/// The same where the read itself fails, and not the call as a whole.
#[cfg(feature = "ceg-under-test")]
#[tokio::test]
async fn a_key_record_that_the_disk_does_not_give_is_not_said_to_be_missing() {
    use crate::store::ceg::watched::cannot_read;
    let folder = tempfile::tempdir().expect("a folder");
    let ceg = CegBackend::open(folder.path()).await.expect("a store");
    ceg.rotate_master_key(None, me()).await.expect("a key");
    cannot_read(folder.path(), KEYS.rows, 1);
    let said = ceg.is_healthy().await;
    assert_eq!(cannot_read(folder.path(), KEYS.rows, 0), 0, "it was met");
    assert!(said.is_err(), "{said:?}");
    assert!(ceg.is_healthy().await.expect("an answer"));
}

/// Put these rows into the file of an SQLite store, as they are.
fn into_the_file(path: &std::path::Path, table: &Table, rows: &[Row]) {
    let conn = rusqlite::Connection::open(path).expect("the file");
    for row in rows {
        let (mut names, mut values) = (vec![], vec![]);
        for (name, cell) in row.cells() {
            names.push(name.to_owned());
            values.push(match cell {
                Cell::Int(n) => rusqlite::types::Value::Integer(*n),
                Cell::Real(bits) => rusqlite::types::Value::Real(f64::from_bits(*bits)),
                Cell::Text(text) => rusqlite::types::Value::Text(text.clone()),
                Cell::Bytes(bytes) => rusqlite::types::Value::Blob(bytes.clone()),
            });
        }
        let marks = vec!["?"; names.len()].join(", ");
        let sql = format!(
            "INSERT INTO {} ({}) VALUES ({marks})",
            table.name,
            names.join(", ")
        );
        let done = conn.execute(&sql, rusqlite::params_from_iter(values));
        assert_eq!(done.expect("put"), 1);
    }
}

/// How many of these sealed texts are in the file of an SQLite store, or in what stands beside it.
fn sealed_in(path: &std::path::Path, rows: &[Row]) -> usize {
    let wal = std::path::PathBuf::from(format!("{}-wal", path.display()));
    let all = [path.to_owned(), wal].map(|file| std::fs::read(file).unwrap_or_default());
    let is_in = |mark: &[u8]| all.iter().any(|f| f.windows(mark.len()).any(|w| w == mark));
    let sealed = rows.iter().map(|row| row.bytes("encrypted_value"));
    sealed.filter(|mark| is_in(mark.as_ref().unwrap())).count()
}

/// A store that was moved from one of SQLite, and holds its file. Both have these secrets, put there by hand, for the move does not take them yet. The connection
/// that is given has the file open, so it cannot be emptied before that goes.
async fn beside_an_older_file(
    path: &std::path::Path,
    keys: &[Row],
    rows: &[Row],
) -> (CegBackend, rusqlite::Connection) {
    use crate::store::moving::over::{folder_of, move_it, How, OldFile};
    let old = SqliteBackend::open(path.display().to_string()).await;
    let old = old.expect("a store");
    old.run_migrations().await.expect("migrated");
    drop(old);
    let go = &mut |_| std::ops::ControlFlow::Continue(());
    drop(move_it(path, &How::default(), go).expect("moved"));
    into_the_file(path, &KEYS, keys);
    into_the_file(path, &SECRETS, rows);
    let reader = rusqlite::Connection::open(path).expect("the file");
    let n = reader.query_row("SELECT count(*) FROM cirislens_secrets_secrets", [], |r| {
        r.get::<_, i64>(0)
    });
    assert_eq!(n.expect("a count"), rows.len() as i64);
    let ceg = CegBackend::open(folder_of(path)).await.expect("a store");
    assert!(matches!(ceg.news().old_file, OldFile::Holds(_)));
    put(&ceg, &KEYS, keys.to_vec()).await;
    put(&ceg, &SECRETS, rows.to_vec()).await;
    (ceg, reader)
}

/// **To forget a secret that the older store's file has, and to change the key, empties that file first.** Where it cannot be emptied, for somebody has it open, nothing is
/// forgotten or changed. To forget one that the file never had leaves it as it is, for it may be the only place that has something that was lost here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_forgotten_or_changed_goes_from_the_older_file_first() {
    use crate::store::moving::over::OldFile;
    let left = left_under_software_keys().await;
    let (keys, rows) = (left.of(&KEYS), left.of(&SECRETS));
    for forgets in [true, false] {
        let home = tempfile::tempdir().expect("a folder");
        let path = home.path().join("store.db");
        let (ceg, reader) = beside_an_older_file(&path, &keys, &rows).await;
        let new = ceg.rotate_master_key(None, me()).await.expect("a key");
        let act = async || match forgets {
            true => ceg.forget_secret(ID, me()).await,
            false => {
                let done = ceg.reencrypt_all(new.clone(), me()).await;
                done.map(|done| done.success)
            }
        };
        let before = held(&ceg, &SECRETS).await;
        let refused = act().await.expect_err("it is in the old file still");
        let refused = refused.to_string();
        assert!(refused.contains("cannot be erased yet"), "{refused}");
        assert_eq!(held(&ceg, &SECRETS).await, before);
        drop(reader);
        let none = ceg.forget_secret(&Uuid::new_v4().to_string(), me()).await;
        assert!(!none.expect("none"));
        let later = ceg.store_secret("later".into(), "later".into(), me()).await;
        later.expect("stored");
        let later = of_name(&ceg, "later").await.remove(0);
        assert!(ceg.forget_secret(&later, me()).await.expect("forgotten"));
        assert_eq!(sealed_in(&path, &rows), 4);
        assert!(matches!(ceg.news().old_file, OldFile::Holds(_)));
        assert!(act().await.expect("done"));
        assert_eq!(sealed_in(&path, &rows), 0, "sealed texts are left there");
        assert_eq!(ceg.news().old_file, OldFile::Empty);
        assert_eq!(texts(&ceg).await.len(), if forgets { 3 } else { 4 });
    }
}

/// An older file that does not answer whether it has the secret is emptied, and so it is where the secret's record cannot be read and its uuid is not known.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_older_file_that_cannot_be_asked_is_emptied() {
    use crate::store::moving::over::OldFile;
    let left = left_under_software_keys().await;
    let (keys, rows) = (left.of(&KEYS), left.of(&SECRETS));
    for answers in [false, true] {
        let home = tempfile::tempdir().expect("a folder");
        let path = home.path().join("store.db");
        let (ceg, reader) = beside_an_older_file(&path, &keys, &rows).await;
        let later = ceg.store_secret("later".into(), "later".into(), me()).await;
        later.expect("stored");
        let mut later = of_name(&ceg, "later").await.remove(0);
        if answers {
            let key = SECRETS.at(&[&later]);
            later = hex::encode(&key);
            damage(&ceg, &SECRETS, key).await;
        } else {
            let renamed =
                "ALTER TABLE cirislens_secrets_secrets RENAME COLUMN secret_uuid TO another";
            reader.execute_batch(renamed).expect("renamed");
        }
        drop(reader);
        assert_eq!(sealed_in(&path, &rows), 4);
        assert!(ceg.forget_secret(&later, me()).await.expect("forgotten"));
        assert_eq!(sealed_in(&path, &rows), 0, "sealed texts are left there");
        assert_eq!(ceg.news().old_file, OldFile::Empty);
    }
}

/// Whatever is sealed, and the HMAC, can be another one, and every key that the record makes stays as it is: so none of them tells a text.
#[test]
fn no_key_goes_by_what_is_sealed() {
    let mut row = new_row(Uuid::new_v4(), "a", Sensitivity::Low, "p");
    row.set("created_at", "2027-01-01 00:00:00.000")
        .set("encryption_key_ref", "k")
        .set("source_message_id", "m")
        .set(NTH, 3);
    let keys = |fill: u8| {
        let mut row = row.clone();
        for column in ["encrypted_value", "salt", "nonce", "content_hmac"] {
            row.set(column, vec![fill; 32]);
        }
        let facts = SECRETS.facts_of(&row).expect("its facts").into_iter();
        facts
            .map(|(space, key, _)| (space, key))
            .collect::<Vec<_>>()
    };
    assert_eq!(keys(1), keys(2));
    assert_eq!(keys(1).len(), 8, "the record and a place in each list");
}
