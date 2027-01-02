//! **A copy of a store while the node runs** (CIRISPersist#1389, `design/ceg-store/COPY.md`), on real files: made, looked at, put back and opened.
//! What happens at every cut and every error the crate's own tests have (`ceg-store/tests/store_copied.rs`).
#![cfg(all(feature = "ceg-under-test", feature = "cirisgraph"))]

#[path = "common/agent_places.rs"]
#[allow(unused_imports)]
mod agent_places;
#[path = "common/agent_scene.rs"]
#[allow(unused_imports)]
mod agent_scene;
#[path = "common/erase_scene.rs"]
#[allow(unused_imports)]
mod erase_scene;
#[path = "common/scene_clock.rs"]
mod scene_clock;

use agent_places::{put, says, Two};
use ciris_persist::ask::produce::{
    content_row, file_row, ContentFacts, FileAddress, FileBody, FoundedRoom, GroupKind, RoomVoice,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::store::ceg::{CegBackend, Signal, StoreCopy, WrongInCopy};
use ciris_persist::{BackendDispatch, Engine};
use ciris_verify_core::cde::Value;
use erase_scene::*;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MEMORY: &str = "ceg::memory:";

fn ceg(engine: &Engine) -> &CegBackend {
    let BackendDispatch::Ceg(b) = engine.backend() else {
        panic!("not the CEG store")
    };
    b
}

fn address(folder: &Path) -> String {
    format!("ceg://{}", folder.display())
}

/// Every kind of record that a device keeps, by the list of the code.
fn kinds() -> Vec<&'static str> {
    let kinds: Vec<_> = include_str!("../src/store/ceg/spaces.rs")
        .lines()
        .filter_map(|l| l.trim().strip_suffix(';')?.split_once(" = "))
        .filter(|(name, n)| {
            n.parse::<u16>().is_ok() && name.chars().all(|c| c.is_ascii_uppercase() || c == '_')
        })
        .map(|(name, _)| name)
        .collect();
    assert!(kinds.len() > 75, "{kinds:?}");
    kinds
}

/// All records of the device.
async fn records(store: &CegBackend) -> BTreeMap<(&'static str, Vec<u8>), Vec<u8>> {
    let (t, mut all) = (store.for_tests(), BTreeMap::new());
    for kind in kinds() {
        for key in t.fact_keys(kind).await.unwrap() {
            let value = t.fact(kind, &key).await.unwrap().expect("it reads");
            all.insert((kind, key), value);
        }
    }
    all
}

fn copied(folder: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(folder).unwrap() {
        let (from, to) = {
            let entry = entry.unwrap();
            (entry.path(), to.join(entry.file_name()))
        };
        if from.is_dir() {
            copied(&from, &to);
        } else {
            std::fs::copy(from, to).unwrap();
        }
    }
}

/// A public room of the author's with files and words in it, as a node that is no member holds it.
struct Room {
    author: Person,
    founded: FoundedRoom,
    head: [u8; 32],
}

impl Room {
    async fn on(node: &Engine) -> Self {
        let author = person(0x72, MEMORY).await;
        let (founding, _, head, founded) = chat_in_room(&author, &author, "the first", 7).await;
        for st in [&author.record, &founding] {
            node.put_edition2_statement(st, None).await.unwrap();
        }
        Self {
            author,
            founded,
            head,
        }
    }

    fn facts(&self, n: u64) -> ContentFacts<'_> {
        ContentFacts {
            kind: GroupKind::Community,
            group: &self.founded.group,
            head: &self.head,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: 2000 + n,
        }
    }

    async fn words(&self, n: u64) -> Vec<u8> {
        let words = Value::Map(vec![
            (Value::Text("n".into()), Value::Uint(n)),
            (Value::Text("text".into()), Value::Text("words".into())),
        ]);
        let pen = &self.author.pen;
        let draft = content_row(pen, "chat:message:v1", &words, &self.facts(n)).unwrap();
        self.author.engine.sign_blind_draft(&draft).await.unwrap()
    }

    /// The row of a file, and its bytes.
    async fn file(&self, n: u64, len: usize) -> (Vec<u8>, Vec<u8>) {
        let bytes: Vec<u8> = (0..len as u64)
            .map(|i| ((i * 31) >> 3) as u8 ^ n as u8)
            .collect();
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
        let body = FileBody::Public {
            format: "application/octet-stream",
            name: "f.bin",
            codec: None,
        };
        let (pen, at) = (&self.author.pen, FileAddress::Digest(&digest));
        let row = file_row(pen, at, len as u64, None, &body, &self.facts(n)).unwrap();
        let row = self.author.engine.sign_draft(&row.draft).await.unwrap();
        (row, bytes)
    }
}

/// The statement as it is held: private words are kept beside it, so it can have other bytes than what was put.
async fn held(node: &Engine, statement: &[u8]) -> Option<Vec<u8>> {
    let read = ciris_persist::ask::rows::decode_statement(statement).unwrap();
    let directory = node.federation_directory();
    directory
        .edition2_statement(&read.statement_id)
        .await
        .unwrap()
}

async fn holds(node: &Engine, statement: &[u8]) -> bool {
    held(node, statement).await.is_some()
}

async fn blob(node: &Engine, bytes: &[u8]) -> bool {
    let id = Sha256::digest(bytes).into();
    let read = node.blob(&id).await.unwrap();
    assert!(read.as_deref().is_none_or(|b| b == bytes));
    read.is_some()
}

async fn copy(node: &Engine, to: &Path) -> StoreCopy {
    let made = node.copy_store(to).await.unwrap();
    made.expect("this store makes one")
}

/// What a start writes down for itself, and what is written beside the work: it is not the same after another open.
const OF_A_START: [&str; 2] = ["DEVICE", "VOICE_PROOF"];

/// A node with an agent's records, sealed with its content key, with statements, blobs and records of every kind is copied, looked at, put back in the store's place and started: it answers as the
/// first one did, and says at each start where it comes from. What was written and what was erased after the copy is as it was before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_put_back_answers_as_the_first_did() {
    let home = tempfile::tempdir().unwrap();
    let (folder, to) = (home.path().join("store"), home.path().join("copies/one"));
    let two = Two::new([&address(&folder), MEMORY]).await;
    let node = two.one();
    put(node, "user/1", json!({"words": "before"})).await;
    put(node, "user/2", json!({"words": "another"})).await;
    let room = Room::on(node).await;
    let (row, bytes) = room.file(1, 300_000).await;
    node.put_edition2_statement(&row, None).await.unwrap();
    let id = RowId::of_statement(&row).unwrap();
    node.put_file_bytes(&id, &bytes).await.unwrap();
    let words = room.words(2).await;
    node.put_edition2_statement(&words, None).await.unwrap();
    // one of each kind that the scene has none of
    let t = ceg(node).for_tests();
    let there = t.counts().await.unwrap().facts;
    let mut by_hand = vec![];
    for kind in kinds().into_iter().filter(|k| !there.contains_key(k)) {
        // what each start reads to do something by it is not written by hand
        if READ_AT_A_START.contains(&kind) {
            continue;
        }
        t.put_fact(kind, &[0xF7; 40], kind.as_bytes())
            .await
            .unwrap();
        by_hand.push(kind);
    }
    println!("kinds of the scene {there:?}; by hand {by_hand:?}");
    let news = node.store_news().unwrap();
    assert!(news.from_a_copy.is_none() && news.is_well(), "{news:?}");
    assert!(!node.copy_was_judged().await.unwrap(), "it is no copy");
    let (before, counted) = (records(ceg(node)).await, t.counts().await.unwrap());

    let first = [held(node, &row).await, held(node, &words).await];
    assert!(first.iter().all(Option::is_some));
    let begun = scene_clock::now();
    let said = copy(node, &to).await;
    assert!(
        said.made.timestamp_millis() >= begun.timestamp_millis() && said.made <= scene_clock::now()
    );
    assert_eq!(said.left_out, [""; 0]);
    // the store goes on, and the copy does not
    put(node, "user/1", json!({"words": "after"})).await;
    let later = room.words(3).await;
    node.put_edition2_statement(&later, None).await.unwrap();
    assert!(
        ceg(node)
            .for_tests()
            .erase_row(&RowId::of_statement(&words).unwrap().0)
            .await
            .unwrap()
            > 0
    );
    assert!(!holds(node, &words).await);

    let found = Engine::check_store_copy(&to).await.unwrap();
    assert_eq!(found.wrong, []);
    assert_eq!(found.copy.made, said.made);
    assert_eq!(
        (Some(found.statements), Some(found.records)),
        (said.statements, said.records)
    );
    assert_eq!(
        found.statements,
        (counted.statements + counted.erased) as u64
    );
    assert_eq!(
        found.records,
        (counted.facts.values().sum::<usize>() + counted.pieces) as u64
    );
    assert_eq!(found.blobs, counted.pieces as u64);

    // the node is stopped, and the folder takes the place of its store's
    drop(two);
    std::fs::rename(&folder, home.path().join("the older one")).unwrap();
    std::fs::rename(&to, &folder).unwrap();
    let mut put_back = None;
    for start in 0..3 {
        scene_clock::later(5_000);
        let node = typed_person(0x16, &address(&folder), "agent").await.engine;
        let news = node.store_news().unwrap();
        let from = news.from_a_copy.expect("it says where it comes from");
        // not before the host has judged it, and then for good
        assert_eq!(
            (news.is_well(), from.judged),
            (start == 2, start == 2),
            "{news:?}"
        );
        // the host that listens only to signals hears it too
        let mut signals = node.store_signals().unwrap();
        let sent: Vec<_> = std::iter::from_fn(|| signals.try_recv().ok()).collect();
        assert_eq!(
            sent.contains(&Signal::PutBackFromACopy),
            start < 2,
            "start {start}: {sent:?}"
        );
        if start == 1 {
            assert!(node.copy_was_judged().await.unwrap());
            assert!(!node.copy_was_judged().await.unwrap(), "a second time");
            let news = node.store_news().unwrap();
            assert!(
                news.is_well() && news.from_a_copy.unwrap().judged,
                "{news:?}"
            );
        }
        assert_eq!(from.made, said.made);
        assert!(from.put_back > from.made && from.put_back <= scene_clock::now());
        assert_eq!(
            *put_back.get_or_insert(from.put_back),
            from.put_back,
            "start {start}"
        );

        assert_eq!(says(&node, "user/1").await.unwrap()["words"], "before");
        assert_eq!(says(&node, "user/2").await.unwrap()["words"], "another");
        assert_eq!([held(&node, &row).await, held(&node, &words).await], first);
        assert!(!holds(&node, &later).await);
        assert!(blob(&node, &bytes).await);
        let now = records(ceg(&node)).await;
        let differs: Vec<_> = before
            .iter()
            .filter(|(k, v)| !OF_A_START.contains(&k.0) && now.get(k) != Some(v))
            .map(|(k, _)| k.0)
            .chain(
                now.keys()
                    .filter(|k| !OF_A_START.contains(&k.0) && !before.contains_key(k))
                    .map(|k| k.0),
            )
            .collect();
        assert_eq!(differs, [""; 0], "start {start}");
        let counts = ceg(&node).for_tests().counts().await.unwrap();
        assert_eq!(
            (counts.statements, counts.erased, counts.pieces),
            (counted.statements, counted.erased, counted.pieces)
        );
        // it is a store, and no copy any more
        drop(node);
        let refused = Engine::check_store_copy(&folder).await.unwrap_err();
        assert!(refused.to_string().contains("is a store now"), "{refused}");
    }
}

/// What a start reads and acts by, so that nothing is put there by hand: a note of a delete that is not done, a halt, a key.
const READ_AT_A_START: [&str; 21] = [
    "BLOB",
    "BLOB_GOING",
    "ROWS_DROPPING",
    "CONTENT_MASTER",
    "CONTENT_KEM",
    "FOLD",
    "KEYS",
    "REVOCATIONS",
    "PURGE_NOTICES",
    "PURGE_ORDER",
    "TOMBSTONES",
    "TOMBSTONED",
    "ROW_STUBS",
    "ATTESTATIONS",
    "HALTS",
    "REMOVAL_ACKS",
    "LEFT_AT_MOVE",
    "NAMES_UNDER_WAY",
    "VOICE_PROOF",
    "DEVICE",
    "RECEIPTS",
];

/// Somebody writes the whole time: one statement, one record, one blob and one node of the agent after the other, and after each it is known how far that is. The copy has the state of one moment of
/// it: everything that was confirmed when it was begun, and of what came later the first so many.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copy_that_is_made_while_the_node_writes() {
    const MOST: usize = 400;
    let home = tempfile::tempdir().unwrap();
    let two = Two::new([&address(&home.path().join("store")), MEMORY]).await;
    let room = Arc::new(Room::on(two.one()).await);
    let mut rows = vec![];
    for n in 0..MOST as u64 / 4 {
        rows.push((room.words(n).await, room.file(1000 + n, 70_000).await));
    }
    let (two, rows) = (Arc::new(two), Arc::new(rows));
    let (begun, done) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let writer = tokio::spawn({
        let (two, rows) = (two.clone(), rows.clone());
        let (begun, done) = (begun.clone(), done.clone());
        async move {
            let node = two.one();
            for n in 0..MOST {
                begun.store(n + 1, SeqCst);
                let (words, (row, bytes)) = &rows[n / 4];
                match n % 4 {
                    0 => {
                        node.put_edition2_statement(words, None).await.unwrap();
                    }
                    1 => {
                        let t = ceg(node).for_tests();
                        let key = (n as u64).to_be_bytes();
                        t.put_fact("TASKS", &key, b"a task").await.unwrap();
                    }
                    2 => {
                        node.put_edition2_statement(row, None).await.unwrap();
                        let id = RowId::of_statement(row).unwrap();
                        node.put_file_bytes(&id, bytes).await.unwrap();
                    }
                    _ => put(node, &format!("user/{n}"), json!({"n": n})).await,
                }
                done.store(n + 1, SeqCst);
            }
        }
    });
    let mut moments = vec![];
    for n in 0.. {
        // the writer ends before this does if the machine is slow
        if writer.is_finished() || n == 6 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
        let to = home.path().join(format!("copy {n}"));
        let least = done.load(SeqCst);
        copy(two.one(), &to).await;
        moments.push((to, least, begun.load(SeqCst)));
    }
    writer.await.unwrap();
    println!(
        "{:?}",
        moments.iter().map(|m| (m.1, m.2)).collect::<Vec<_>>()
    );
    assert!(
        moments.iter().any(|(_, a, b)| a < b && *b < MOST),
        "none was made beside the work: {moments:?}"
    );
    for (to, least, most) in moments {
        let found = Engine::check_store_copy(&to).await.unwrap();
        assert_eq!(found.wrong, [], "{to:?}");
        let node = typed_person(0x16, &address(&to), "agent").await.engine;
        let mut has = vec![];
        for n in 0..MOST {
            let (words, (_, bytes)) = &rows[n / 4];
            has.push(match n % 4 {
                0 => holds(&node, words).await,
                1 => {
                    let t = ceg(&node).for_tests();
                    let key = (n as u64).to_be_bytes();
                    t.fact("TASKS", &key).await.unwrap().is_some()
                }
                2 => blob(&node, bytes).await,
                _ => says(&node, &format!("user/{n}")).await.is_some(),
            });
        }
        let first = has.iter().position(|h| !h).unwrap_or(MOST);
        assert!(
            (least..=most).contains(&first),
            "{to:?}: {first} and not from {least} to {most}"
        );
        assert!(has[first..].iter().all(|h| !h), "{to:?}: a hole at {first}");
    }
}

/// Where no copy can go, in words. What was there stays, and the next copy works.
#[tokio::test]
async fn a_copy_is_refused_in_words() {
    let home = tempfile::tempdir().unwrap();
    let folder = home.path().join("store");
    let node = person(0x21, &address(&folder)).await.engine;
    let to = home.path().join("copy");
    std::fs::create_dir(&to).unwrap();
    std::fs::write(to.join("mine"), b"x").unwrap();
    for (to, why) in [(&to, "something in it"), (&folder.join("in it"), "its own")] {
        let said = node.copy_store(to).await.unwrap_err().to_string();
        assert!(said.contains(why), "{said}");
    }
    assert_eq!(std::fs::read(to.join("mine")).unwrap(), b"x");
    assert!(!folder.join("in it").exists());
    std::fs::remove_file(to.join("mine")).unwrap();
    copy(&node, &to).await;
    assert!(node.copy_store(&to).await.is_err(), "over a copy");
    // one in memory, as tests of a host have it
    let node = person(0x22, MEMORY).await.engine;
    copy(&node, &home.path().join("of memory")).await;
    let found = Engine::check_store_copy(home.path().join("of memory")).await;
    assert_eq!(found.unwrap().wrong, []);
}

/// A store of SQLite is not copied by these doors, and they say so: `None`, and nothing is made. Nor does the look take its folder for a copy.
#[cfg(feature = "sqlite")]
#[tokio::test]
async fn a_store_of_sqlite_is_not_copied() {
    let home = tempfile::tempdir().unwrap();
    use ciris_persist::store::Backend as _;
    // not by its address: with the feature of these tests that opens the new store
    let sqlite = ciris_persist::store::SqliteBackend::open_in_memory()
        .await
        .unwrap();
    sqlite.run_migrations().await.unwrap();
    let signer = ciris_keyring::Ed25519SoftwareSigner::from_bytes(&[0x23; 32], "sqlite").unwrap();
    let node = Engine::from_shared(BackendDispatch::Sqlite(Arc::new(sqlite)), Arc::new(signer));
    let to = home.path().join("copy");
    assert_eq!(node.copy_store(&to).await.unwrap(), None);
    assert!(!to.exists());
    assert!(!node.copy_was_judged().await.unwrap());
    std::fs::write(home.path().join("node.db"), b"SQLite format 3").unwrap();
    assert!(Engine::check_store_copy(home.path()).await.is_err());
}

/// The look names what is wrong: a statement by its id, a blob by its hash, a file by its name, and no text. A copy that lost a file is not started.
#[tokio::test]
async fn the_look_names_what_is_damaged() {
    let home = tempfile::tempdir().unwrap();
    let (folder, to) = (home.path().join("store"), home.path().join("copy"));
    let node = person(0x21, &address(&folder)).await.engine;
    let room = Room::on(&node).await;
    let (words, (row, bytes)) = (room.words(1).await, room.file(2, 90_000).await);
    for st in [&words, &row] {
        node.put_edition2_statement(st, None).await.unwrap();
    }
    let id = RowId::of_statement(&row).unwrap();
    node.put_file_bytes(&id, &bytes).await.unwrap();
    copy(&node, &to).await;
    let hurt = |folder: &Path, what: &[u8]| {
        let mut left = vec![folder.to_path_buf()];
        while let Some(path) = left.pop() {
            if path.is_dir() {
                left.extend(std::fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
                continue;
            }
            let mut b = std::fs::read(&path).unwrap();
            if path.file_name().is_some_and(|n| n != "index") {
                if let Some(at) = b.windows(what.len()).position(|w| w == what) {
                    b[at + 9] ^= 1;
                    std::fs::write(&path, b).unwrap();
                    return;
                }
            }
        }
        panic!("it is in no file");
    };
    let statement = ciris_persist::ask::rows::decode_statement(&row)
        .unwrap()
        .statement_id;
    let cases = [
        (row.clone(), WrongInCopy::Statement(statement)),
        (
            bytes[40_000..40_100].to_vec(),
            WrongInCopy::Blob(Sha256::digest(&bytes).into()),
        ),
    ];
    for (n, (what, is)) in cases.into_iter().enumerate() {
        let hurt_one = home.path().join(format!("hurt {n}"));
        copied(&to, &hurt_one);
        hurt(&hurt_one, &what);
        let wrong = Engine::check_store_copy(&hurt_one).await.unwrap().wrong;
        assert!(wrong.contains(&is), "{wrong:?}");
        // it can be put back all the same
        CegBackend::open(&hurt_one).await.unwrap();
    }
    std::fs::remove_file(to.join("own-00000001")).unwrap();
    let wrong = Engine::check_store_copy(&to).await.unwrap().wrong;
    let file = WrongInCopy::File("own-00000001".into());
    assert!(wrong.contains(&file), "{wrong:?}");
    let said = CegBackend::open(&to).await.err().unwrap().to_string();
    assert!(
        said.contains("not whole") && said.contains("own-00000001"),
        "{said}"
    );
}

/// What a process of the tests below does, if the environment says so.
#[tokio::test]
#[ignore = "a helper process of the tests below"]
async fn another_process() {
    let of = |name| std::env::var_os(name).map(PathBuf::from);
    let Some(folder) = of("STORE_COPY_OPEN") else {
        return;
    };
    let store = CegBackend::open(&folder).await.unwrap();
    if let Some(to) = of("STORE_COPY_TO") {
        store.copy_store(to).await.unwrap();
    }
    std::fs::write(of("STORE_COPY_DONE").unwrap(), b"done").unwrap();
    // it goes only when it is killed: nothing is closed
    std::thread::sleep(Duration::from_secs(600));
}

struct Other(Child);

impl Other {
    fn new(folder: &Path, to: Option<&Path>, done: &Path) -> Self {
        let mut it = Command::new(std::env::current_exe().unwrap());
        it.args(["--exact", "another_process", "--ignored"])
            .env("STORE_COPY_OPEN", folder)
            .env("STORE_COPY_DONE", done)
            .stdout(Stdio::null());
        if let Some(to) = to {
            it.env("STORE_COPY_TO", to);
        }
        Self(it.spawn().unwrap())
    }

    /// Kill it so long after there is this file.
    fn killed_after(mut self, file: &Path, more: Duration) {
        let begun = Instant::now();
        while !file.exists() {
            assert!(self.0.try_wait().unwrap().is_none(), "it ended by itself");
            assert!(begun.elapsed() < Duration::from_secs(120), "{file:?}");
            std::hint::spin_loop();
        }
        std::thread::sleep(more);
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }
}

impl Drop for Other {
    fn drop(&mut self) {
        _ = self.0.kill();
        _ = self.0.wait();
    }
}

async fn filled(folder: &Path) -> BTreeMap<(&'static str, Vec<u8>), Vec<u8>> {
    let store = CegBackend::open(folder).await.unwrap();
    let t = store.for_tests();
    for n in 0..40u8 {
        t.put_fact("TASKS", &[n; 8], &vec![n; 3000]).await.unwrap();
        t.put_piece(&vec![n; 1 << 20]).await.unwrap();
    }
    records(&store).await
}

fn without_a_starts(
    mut all: BTreeMap<(&'static str, Vec<u8>), Vec<u8>>,
) -> BTreeMap<(&'static str, Vec<u8>), Vec<u8>> {
    all.retain(|k, _| !OF_A_START.contains(&k.0));
    all
}

/// The process that makes a copy is killed in the middle: what there is of it is refused by every start and by the look, or it is whole; the store has lost nothing, and the next copy works.
#[tokio::test]
async fn a_process_killed_while_it_copies() {
    let home = tempfile::tempdir().unwrap();
    let folder = home.path().join("store");
    let all = without_a_starts(filled(&folder).await);
    let (mut refused, mut whole) = (0, 0);
    for (n, ms) in [0, 2, 5, 10, 20, 40, 80, 160].into_iter().enumerate() {
        let to = home.path().join(format!("copy {n}"));
        let done = home.path().join(format!("done {n}"));
        Other::new(&folder, Some(&to), &done)
            .killed_after(&to.join("copying"), Duration::from_millis(ms));
        let looked = Engine::check_store_copy(&to).await;
        match CegBackend::open(&to).await {
            Err(e) => {
                let said = e.to_string();
                assert!(
                    said.contains("never finished") || said.contains("not whole"),
                    "{said}"
                );
                assert!(looked.is_err() && !done.exists());
                refused += 1;
            }
            Ok(copy) => {
                assert_eq!(looked.unwrap().wrong, []);
                assert!(copy.news().from_a_copy.is_some());
                assert!(without_a_starts(records(&copy).await) == all);
                whole += 1;
            }
        }
        _ = std::fs::remove_dir_all(&to);
    }
    println!("{refused} refused, {whole} whole");
    assert!(refused > 0);
    let store = CegBackend::open(&folder).await.unwrap();
    assert!(without_a_starts(records(&store).await) == all);
    assert!(store.news().is_well() && store.news().from_a_copy.is_none());
    let to = home.path().join("the next");
    store.copy_store(&to).await.unwrap();
    assert_eq!(Engine::check_store_copy(&to).await.unwrap().wrong, []);
}

/// The process that starts on a copy for the first time is killed in the middle: the next start goes on with it, everything is there, and it says where it comes from.
#[tokio::test]
async fn a_process_killed_in_the_first_open() {
    let home = tempfile::tempdir().unwrap();
    let folder = home.path().join("store");
    let all = without_a_starts(filled(&folder).await);
    let copy = home.path().join("copy");
    let made = {
        let store = CegBackend::open(&folder).await.unwrap();
        store.copy_store(&copy).await.unwrap().made
    };
    let (mut in_the_middle, mut with_its_word) = (0, 0);
    for (n, us) in [0, 0, 0, 200, 500, 1000, 3000, 10_000, 50_000]
        .into_iter()
        .enumerate()
    {
        let (one, done) = (
            home.path().join(format!("store {n}")),
            home.path().join(format!("done {n}")),
        );
        copied(&copy, &one);
        // the first thing that an open writes there
        Other::new(&one, None, &done)
            .killed_after(&one.join("from-a-copy"), Duration::from_micros(us));
        in_the_middle += usize::from(!done.exists());
        with_its_word += usize::from(one.join("copied").exists());
        let mut put_back = None;
        for _ in 0..2 {
            let store = CegBackend::open(&one).await.unwrap();
            let news = store.news();
            let from = news.from_a_copy.expect("it says where it comes from");
            assert!(
                !from.judged && !news.is_well() && from.made == made,
                "{news:?}"
            );
            assert_eq!(*put_back.get_or_insert(from.put_back), from.put_back);
            assert!(without_a_starts(records(&store).await) == all, "{n}");
            assert!(!one.join("copied").exists());
        }
        std::fs::remove_dir_all(&one).unwrap();
    }
    println!("{in_the_middle} killed in the middle, {with_its_word} of them before `copied` went");
    assert!(in_the_middle > 2);
}
