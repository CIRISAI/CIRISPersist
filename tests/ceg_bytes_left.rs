//! **Withdrawn words that another row may need, where that row cannot be read** (the new store alone).
//!
//! `m` has read `a`'s words elsewhere and sends them as `m`'s own, so the same bytes came with two rows. `m` withdraws.
//! While `a`'s row can be read the words stay, for they are `a`'s too. While it is damaged nobody can know that, so the delete
//! waits, the host is told, and `m`'s row gives them to nobody. With one row alone they go.
#![cfg(all(feature = "sqlite", feature = "ceg-under-test"))]

#[allow(unused_macros)]
#[path = "common/unread_world.rs"]
mod world;

use ciris_persist::ask::disclosures::Fetched;
use ciris_persist::ask::produce::{
    content_row, content_withdraw, found_room, further_voice, ContentFacts, Founder, Founding,
    GroupKind, Retraction, RoomVoice,
};
use ciris_persist::federation::edition2::emit::{draft_row, sorted_map};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::erasable::{self, BlindDraft};
use ciris_persist::store::ceg::{CegBackend, WhyLeft};
use ciris_persist::BackendDispatch;
use ciris_verify_core::cde::{self, Value};
use world::{person, put, sign, Person};

fn t(x: &str) -> Value {
    Value::Text(x.to_owned())
}

fn id(st: &[u8]) -> RowId {
    RowId::of_statement(st).expect("row id")
}

struct Room {
    kind: GroupKind,
    group: String,
    head: [u8; 32],
}

impl Room {
    fn facts(&self, at: u64) -> ContentFacts<'_> {
        ContentFacts {
            kind: self.kind,
            group: &self.group,
            head: &self.head,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: at,
        }
    }
}

async fn room(store: &Person, one: &Person, two: &Person) -> Room {
    group(store, GroupKind::Community, &[one, two]).await
}

/// A group its members found together, held on `store`'s node.
async fn group(store: &Person, kind: GroupKind, members: &[&Person]) -> Room {
    let one = members[0];
    let founders: Vec<Founder> = members
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        })
        .collect();
    let f = found_room(
        &one.pen,
        &Founding {
            kind,
            name: "words left",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &world::fresh(),
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let first = sign(one, &f.draft).await;
    put(&store.engine, &first, "founding").await;
    for m in &members[1..] {
        let voice = sign(m, &further_voice(&first, &m.pen).expect("voice")).await;
        put(&store.engine, &voice, "another founder").await;
    }
    Room {
        kind,
        group: f.group.clone(),
        head: id(&first).0,
    }
}

/// A message of `by` with its words, or one that commits to words somebody else has written.
fn message(by: &Person, r: &Room, words: &str, at: u64) -> BlindDraft {
    let body = Value::Map(vec![(t("text"), t(words))]);
    content_row(&by.pen, "chat:message:v1", &body, &r.facts(at)).expect("message")
}

/// `by`'s message in the room `r` whose hidden member is `digest`.
async fn quotes(by: &Person, r: &Room, digest: [u8; 32], at: u64) -> Vec<u8> {
    let d = message(by, r, "hello", at);
    let Value::Map(mut p) = cde::decode(&d.draft.payload).expect("payload") else {
        panic!("the payload is a map");
    };
    let mut set = false;
    for (_, v) in p.iter_mut().filter(|(k, _)| *k == t("body")) {
        let Value::Map(body) = v else {
            panic!("the body is a map");
        };
        for (_, x) in body.iter_mut() {
            if let Value::Array(a) = x {
                *a = vec![Value::Bytes(digest.to_vec())];
                set = true;
            }
        }
    }
    assert!(set, "the message commits to a hidden member");
    let pen = &by.pen;
    let p = sorted_map(p);
    let d = draft_row(&pen.kid, &pen.iss, &pen.iss, "scores", "chat:.", &p).expect("draft");
    sign(by, &d).await
}

/// Hold the statement with the words that `d` minted.
async fn hold(node: &Person, bare: &[u8], d: &BlindDraft) {
    let st = erasable::with_disclosures(bare, &d.disclosures.disclosures).expect("presented");
    put(&node.engine, &st, "a message with its words").await;
}

/// Whether the node gives `to` these words for the row.
async fn gives(node: &Person, to: &Person, st: &[u8], words: &str) -> bool {
    let given = node.engine.fetch_disclosures(&to.pen.iss, &id(st)).await;
    let Fetched::Disclosed(s) = given.expect("fetch") else {
        return false;
    };
    let w = words.as_bytes();
    let has = |s: &[u8]| s.windows(w.len()).any(|x| x == w);
    s.disclosures.iter().any(|d| has(d))
}

fn below(node: &Person) -> &CegBackend {
    match node.engine.backend() {
        BackendDispatch::Ceg(b) => b,
        _ => panic!("the CEG store"),
    }
}

/// In how many files of the store the words are.
fn files_with(folder: &std::path::Path, words: &str) -> usize {
    let mut n = 0;
    for f in std::fs::read_dir(folder).expect("folder") {
        let path = f.expect("entry").path();
        if path.is_dir() {
            n += files_with(&path, words);
        } else if let Ok(bytes) = std::fs::read(&path) {
            let w = words.as_bytes();
            n += usize::from(bytes.windows(w.len()).any(|x| x == w));
        }
    }
    n
}

const WORDS: &str = "WORDS THAT TWO ROWS HAVE";

async fn withdrawn_words(the_other_row: &str) {
    let folder = tempfile::tempdir().expect("folder");
    let dsn = format!("ceg://{}", folder.path().join("store").display());
    let (a, b, m) = (
        person(&dsn_of_none()).await,
        person(&dsn).await,
        person(&dsn_of_none()).await,
    );
    let keys = b.engine.set_local_device_keys(Default::default()).await;
    keys.expect("device keys");
    for p in [&a, &b, &m] {
        put(&b.engine, &p.record, "a key record").await;
    }
    let (of_a, of_m) = (room(&b, &a, &b).await, room(&b, &m, &b).await);

    let words = message(&a, &of_a, WORDS, 2000);
    let digest = words.disclosures.digests()[0];
    let quote = quotes(&m, &of_m, digest, 2010).await;
    hold(&b, &quote, &words).await;
    let first = sign(&a, &words.draft).await;
    let there = the_other_row != "none";
    if there {
        hold(&b, &first, &words).await;
        assert!(gives(&b, &b, &first, WORDS).await);
    } else {
        // another row, whole, which does not name them
        let other = message(&a, &of_a, "OTHER WORDS", 2000);
        hold(&b, &sign(&a, &other.draft).await, &other).await;
    }
    assert!(gives(&b, &b, &quote, WORDS).await);
    assert_eq!(files_with(folder.path(), WORDS), 1);
    let store = below(&b);
    let damaged = the_other_row.starts_with("damaged");
    if damaged {
        let done = store.for_tests().damage_row(&id(&first).0).await;
        assert_eq!(done.expect("damage"), 1);
    }

    let target = Retraction {
        target_statement: &quote,
        head: &of_m.head,
        voice: RoomVoice::Public,
        asserted_at_ms: 2020,
    };
    let w = content_withdraw(&m.pen, &target).expect("withdrawal");
    put(&b.engine, &sign(&m, &w).await, "a withdrawal").await;
    for p in [&a, &b, &m] {
        assert!(
            !gives(&b, p, &quote, WORDS).await,
            "to nobody under that row"
        );
    }
    let news = b.engine.store_news().expect("news");
    let waits: Vec<_> = news.waiting.iter().map(|w| w.read).collect();
    let left = store.bytes_left().await.expect("list");
    if !damaged {
        assert_eq!((waits, left), (vec![], vec![]), "{the_other_row}");
        assert_eq!(files_with(folder.path(), WORDS), usize::from(there));
        if there {
            assert!(gives(&b, &b, &first, WORDS).await, "they are a's too");
        }
        return;
    }
    let name = "withdrawn words left: a damaged row may still need them";
    assert_eq!(waits, [name]);
    let [left] = &left[..] else {
        panic!("one: {left:?}")
    };
    let row = id(&first).0;
    assert_eq!(left.why, WhyLeft::ADamagedRowMayNeedThem { row });
    assert_eq!(left.sha256, digest);
    assert_eq!(left.notices.len(), 1);
    assert_eq!(files_with(folder.path(), WORDS), 1, "in their file");

    let sweep = async || b.engine.withdrawal_sweep().await.expect("sweep");
    sweep().await;
    assert_eq!(files_with(folder.path(), WORDS), 1, "and they stay there");
    match the_other_row {
        "damaged, and judged" => {
            assert!(store.delete_bytes_left(&digest).await.expect("delete"));
            assert_eq!(files_with(folder.path(), WORDS), 0);
        }
        "damaged, and offered again" => {
            put(&b.engine, &first, "a's row again").await;
            sweep().await;
            assert!(gives(&b, &b, &first, WORDS).await, "a's row has them");
            assert_eq!(files_with(folder.path(), WORDS), 1);
        }
        "damaged, offered again, and withdrawn" => {
            put(&b.engine, &first, "a's row again").await;
            let target = Retraction {
                target_statement: &first,
                head: &of_a.head,
                ..target
            };
            let w = content_withdraw(&a.pen, &target).expect("withdrawal");
            put(&b.engine, &sign(&a, &w).await, "a's withdrawal").await;
            sweep().await;
            assert_eq!(files_with(folder.path(), WORDS), 0, "nobody has them now");
        }
        other => panic!("{other}"),
    }
    assert_eq!(store.bytes_left().await.expect("list"), []);
}

fn dsn_of_none() -> String {
    "sqlite::memory:".to_owned()
}

/// Run on a big stack: a debug build's scene does not fit a test thread's.
fn big(the_other_row: &'static str) {
    let run = move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_stack_size(64 << 20)
            .build();
        let work = Box::pin(withdrawn_words(the_other_row));
        runtime.expect("runtime").block_on(work);
    };
    let thread = std::thread::Builder::new().stack_size(256 << 20).spawn(run);
    thread.expect("thread").join().expect("the test body");
}

#[test]
fn where_no_other_row_names_them_they_go() {
    big("none");
}

#[test]
fn where_the_other_row_is_whole_they_are_its() {
    big("whole");
}

#[test]
fn where_the_other_row_is_damaged_they_wait_until_it_is_judged() {
    big("damaged, and judged");
}

#[test]
fn where_the_damaged_row_comes_again_they_are_its() {
    big("damaged, and offered again");
}

#[test]
fn where_the_row_that_came_again_is_withdrawn_too_they_go() {
    big("damaged, offered again, and withdrawn");
}
