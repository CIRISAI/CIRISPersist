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
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;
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

/// What the gate says to `to` who asks `node` for this blob of a file of `to`'s.
async fn offered(node: &Person, to: &Person, sid: &str, sha256: &[u8; 32]) -> String {
    use ciris_persist::present::k5::copy::{LinkFacts, Want};
    use ciris_persist::present::k5::planes::LinkShaping;
    let (me, to) = (&node.pen.iss, &to.pen.iss);
    let link = LinkFacts {
        attributed: Some(to.clone()),
        key_matches_row: true,
        announced: false,
        shaping: LinkShaping::None,
        wants: Want::Bytes,
        whole_size: 20_000,
    };
    let said = node
        .engine
        .may_offer_file_blob(me, to, sid, sha256, &link, true);
    match said.await {
        Ok(said) => format!("{said:?}"),
        Err(why) => format!("Error: {why}"),
    }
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
    let left = b.engine.bytes_left().await.expect("list");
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
            assert!(b.engine.delete_bytes_left(&digest).await.expect("delete"));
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
    assert_eq!(b.engine.bytes_left().await.expect("list"), []);
}

/// Both rows are whole and had the same words, and the record that `a`'s row had them is lost or damaged. `m` withdraws. What the store
/// knows of its loss decides whether "nobody else had them" is in doubt.
async fn withdrawn_words_and_a_lost_record(case: &str) {
    use ciris_persist::store::ceg::for_tests;
    let folder = tempfile::tempdir().expect("folder");
    let dsn = format!("ceg://{}", folder.path().join("store").display());
    let (a, mut b, m) = (
        person(&dsn_of_none()).await,
        person(&dsn).await,
        person(&dsn_of_none()).await,
    );
    for p in [&a, &b, &m] {
        put(&b.engine, &p.record, "a key record").await;
    }
    let (of_a, of_m) = (room(&b, &a, &b).await, room(&b, &m, &b).await);
    let words = message(&a, &of_a, WORDS, 2000);
    let digest = words.disclosures.digests()[0];
    let quote = quotes(&m, &of_m, digest, 2010).await;
    hold(&b, &quote, &words).await;
    let first = sign(&a, &words.draft).await;
    let mut key = [digest, id(&first).0].concat();
    match case {
        "nobody knows, no other row" => {}
        "nobody knows, a quote" => {
            put(&b.engine, &first, "without words").await;
        }
        _ => {
            hold(&b, &first, &words).await;
            let below = below(&b).for_tests();
            let record = below.fact("BLOBS_RECEIVED", &key).await.expect("read");
            assert!(record.is_some());
            if ["no loss said", "another is damaged"].contains(&case) {
                let lost = below.delete_fact("BLOBS_RECEIVED", &key).await;
                lost.expect("lost");
            }
        }
    }
    // Something comes after it: a store cannot tell that the very last record of its log was lost.
    let other = message(&a, &of_a, "OTHER WORDS", 2000);
    let st = sign(&a, &other.draft).await;
    hold(&b, &st, &other).await;
    if case == "another is damaged" {
        key = [other.disclosures.digests()[0], id(&st).0].concat();
    }
    b.engine = person(&dsn_of_none()).await.engine;
    let store = folder.path().join("store");
    let whole = match case {
        // the index is kept, and it still has the key
        "damaged" | "another is damaged" => {
            let index = std::fs::read(store.join("index")).expect("the index");
            assert!(for_tests::lose_fact(&store, &key).expect("damaged") > 0);
            std::fs::write(store.join("index"), index).expect("the index");
            true
        }
        "no loss said" => true,
        // there is no such record here, and the store has lost others
        "nobody knows, a quote" | "nobody knows, no other row" => {
            for_tests::say_facts_were_lost(&store).expect("said");
            false
        }
        _ => {
            assert!(for_tests::lose_fact(&store, &key).expect("lost") > 0);
            false
        }
    };
    b.engine = person(&dsn).await.engine;
    let opened = below(&b).for_tests();
    assert_eq!(opened.absence_is_sure(), whole, "{case}");
    let record = opened.fact("BLOBS_RECEIVED", &key).await;
    match case {
        "damaged" | "another is damaged" => assert!(record.is_err(), "{case}: {record:?}"),
        _ => assert_eq!(record.expect("read"), None, "{case}"),
    }
    let keys = b.engine.set_local_device_keys(Default::default()).await;
    keys.expect("device keys");

    let withdraw = async |by: &Person, r: &Room, row: &[u8]| {
        let target = Retraction {
            target_statement: row,
            head: &r.head,
            voice: RoomVoice::Public,
            asserted_at_ms: 2200,
        };
        let w = content_withdraw(&by.pen, &target).expect("withdrawal");
        put(&b.engine, &sign(by, &w).await, "a withdrawal").await;
        b.engine.withdrawal_sweep().await.expect("sweep");
    };
    withdraw(&m, &of_m, &quote).await;
    for p in [&a, &b, &m] {
        assert!(!gives(&b, p, &quote, WORDS).await, "{case}: to nobody");
    }
    let waiting = b.engine.store_news().expect("news").waiting;
    let waits: Vec<_> = waiting.iter().map(|w| w.read).collect();
    let left = b.engine.bytes_left().await.expect("list");
    let row = id(&first).0;
    let (name, why) = match case {
        "damaged" => {
            // its key says that a's row had them, so whoever withdraws has heard of it
            assert_eq!((waits, left), (vec![], vec![]), "{case}");
            assert!(gives(&b, &b, &first, WORDS).await, "they are a's too");
            assert_eq!(files_with(folder.path(), WORDS), 1);
            return;
        }
        "nobody knows, judged"
        | "nobody knows, offered again"
        | "nobody knows, a quote"
        | "nobody knows, both withdrawn" => (
            "words left: another row states their digest, and its record may be lost",
            WhyLeft::ItsRecordMayBeLost { row },
        ),
        "another is damaged" | "nobody knows, no other row" | "no loss said" => {
            assert_eq!((waits, left), (vec![], vec![]), "{case}");
            assert_eq!(files_with(folder.path(), WORDS), 0, "{case}: they go");
            return;
        }
        other => panic!("{other}"),
    };
    assert_eq!(waits, [name], "{case}");
    let [left] = &left[..] else {
        panic!("one: {left:?}")
    };
    assert_eq!((left.sha256, &left.why), (digest, &why), "{case}");
    assert_eq!(files_with(folder.path(), WORDS), 1, "{case}: they wait");
    match case {
        "nobody knows, offered again" => {
            hold(&b, &first, &words).await;
            b.engine.withdrawal_sweep().await.expect("sweep");
            assert!(gives(&b, &b, &first, WORDS).await, "a's row has them");
            assert_eq!(files_with(folder.path(), WORDS), 1);
        }
        "nobody knows, both withdrawn" => {
            withdraw(&a, &of_a, &first).await;
            assert_eq!(files_with(folder.path(), WORDS), 0, "{case}");
        }
        _ => {
            assert!(b.engine.delete_bytes_left(&digest).await.expect("delete"));
            assert_eq!(files_with(folder.path(), WORDS), 0, "{case}");
        }
    }
    assert_eq!(b.engine.bytes_left().await.expect("list"), [], "{case}");
}

/// A large file of `a`'s, and a file row of `m`'s that names its stream. What says whose the stream is, is lost; then `m` withdraws.
/// Nobody can know then that the file is not `m`'s, so its bytes wait. With the head there again they are `a`'s.
/// It is taken in only where the manifest is not held.
async fn withdrawn_file(lost: bool) {
    use ciris_persist::ask::chunks::{plan_file, ManifestOutcome};
    use ciris_persist::ask::produce::{file_row, FileAddress, FileBody};
    use ciris_persist::store::ceg::for_tests;
    let folder = tempfile::tempdir().expect("folder");
    let dsn = format!("ceg://{}", folder.path().join("store").display());
    let (a, mut b, m) = (
        person(&dsn_of_none()).await,
        person(&dsn).await,
        person(&dsn_of_none()).await,
    );
    for p in [&a, &b, &m] {
        put(&b.engine, &p.record, "a key record").await;
    }
    let (of_a, of_m) = (room(&b, &a, &b).await, room(&b, &m, &b).await);
    let sid = format!("file-{}", hex::encode(world::fresh()));
    let bytes: Vec<u8> = (0..45_000_u32).flat_map(u32::to_le_bytes).collect();
    let plan = plan_file(&sid, &bytes, 50_000, None).expect("plan");
    let chunks = plan.chunks.len() as u64;
    let head = a.engine.sign_stream_sth(&sid, &plan.leaves(), chunks).await;
    let head = head.expect("a's head");
    let public = FileBody::Public {
        format: "application/octet-stream",
        name: "big.bin",
        codec: None,
    };
    let file = |by: &Person, r: &Room, at: u64| {
        let address = FileAddress::Stream(&sid);
        let row = file_row(&by.pen, address, plan.size, None, &public, &r.facts(at));
        row.expect("file row").draft
    };
    let row_of_a = sign(&a, &file(&a, &of_a, 2000)).await;
    put(&b.engine, &row_of_a, "a's file").await;
    let its = id(&row_of_a);
    let kept = b
        .engine
        .put_file_manifest(&its, &plan.manifest, &head)
        .await;
    assert!(matches!(kept, Ok(ManifestOutcome::Stored(_))));
    for (n, c) in plan.chunks.iter().enumerate() {
        let put = b.engine.put_file_chunk(&its, n as u64, c).await;
        put.expect("chunk");
    }
    let row_of_m = sign(&m, &file(&m, &of_m, 2100)).await;
    put(&b.engine, &row_of_m, "m's file row").await;

    if lost {
        let below = below(&b).for_tests();
        let [key] = &below.fact_keys("STREAM_HEAD").await.expect("keys")[..] else {
            panic!("one head")
        };
        below.delete_fact("STREAM_HEAD", key).await.expect("lost");
    }
    b.engine = person(&dsn_of_none()).await.engine;
    let store = folder.path().join("store");
    for_tests::say_facts_were_lost(&store).expect("said");
    b.engine = person(&dsn).await.engine;
    let news = b.engine.store_news().expect("news");
    assert!(news.records_lost, "where all goes nothing else shows it");
    let keys = b.engine.set_local_device_keys(Default::default()).await;
    keys.expect("device keys");

    let target = Retraction {
        target_statement: &row_of_m,
        head: &of_m.head,
        voice: RoomVoice::Public,
        asserted_at_ms: 2200,
    };
    let w = content_withdraw(&m.pen, &target).expect("withdrawal");
    put(&b.engine, &sign(&m, &w).await, "m's withdrawal").await;
    b.engine.withdrawal_sweep().await.expect("sweep");
    let whole = async || {
        let held = b.engine.file_holdings(&its).await.expect("holdings");
        held.is_some_and(|h| h.whole())
    };
    let left = b.engine.bytes_left().await.expect("list");
    let news = b.engine.store_news().expect("news");
    if lost {
        assert_eq!(left.len(), plan.chunks.len() + 1, "and its manifest");
        for one in &left {
            let stream = sid.clone();
            assert_eq!(one.why, WhyLeft::NobodyKnowsWhoseStream { stream });
        }
        let waits: Vec<_> = news.waiting.iter().map(|w| w.read).collect();
        assert_eq!(waits, ["bytes of a stream left: whose it is may be lost"]);
        assert!(!whole().await, "without its head it is not shown");
        let again = b
            .engine
            .put_file_manifest(&its, &plan.manifest, &head)
            .await;
        let again = again.expect("the manifest again");
        assert!(matches!(again, ManifestOutcome::AlreadyHeld(_)));
        assert!(!whole().await, "the head is not taken in with it");
        let manifest = plan.manifest_sha256;
        let gone = b.engine.delete_bytes_left(&manifest).await;
        assert!(gone.expect("delete"));
        let again = b
            .engine
            .put_file_manifest(&its, &plan.manifest, &head)
            .await;
        assert!(matches!(again, Ok(ManifestOutcome::Stored(_))));
        b.engine.withdrawal_sweep().await.expect("sweep");
    } else {
        assert_eq!((left, news.waiting), (vec![], vec![]));
    }
    let held = b.engine.file_holdings(&its).await.expect("holdings");
    assert!(whole().await, "it is a's: {held:?}");
    assert_eq!(b.engine.bytes_left().await.expect("list"), []);
}

/// `a` posts a public file twice, each time as a stream of its own, and withdraws the first. Each stream has the list of chunks
/// (v63.9.0), so the bytes are the second file's too. Where every fact is lost that names the second stream ("the same"), nothing but its
/// row says that there is a second file, and the bytes wait for whoever judges.
async fn a_file_posted_twice(case: &str) {
    use ciris_persist::ask::chunks::plan_file;
    use ciris_persist::ask::produce::{file_row, FileAddress, FileBody};
    use ciris_persist::store::ceg::for_tests;
    let folder = tempfile::tempdir().expect("folder");
    let dsn = format!("ceg://{}", folder.path().join("store").display());
    let (a, mut b) = (person(&dsn_of_none()).await, person(&dsn).await);
    for p in [&a, &b] {
        put(&b.engine, &p.record, "a key record").await;
    }
    let of_a = room(&b, &a, &b).await;
    let bytes = |first: u8| {
        let mut bytes: Vec<u8> = (0..45_000_u32).flat_map(u32::to_le_bytes).collect();
        // in each chunk
        bytes.iter_mut().step_by(1_000).for_each(|b| *b = first);
        bytes
    };
    let second = match case {
        // only its row is held
        "another size" => bytes(1)[1..].to_vec(),
        case if case.starts_with("damaged") => bytes(1)[1..].to_vec(),
        "another file of the size" => bytes(2),
        _ => bytes(1),
    };
    let holds = async |bytes: Vec<u8>, at: u64, its_bytes: bool| {
        let sid = format!("file-{}", hex::encode(world::fresh()));
        let plan = plan_file(&sid, &bytes, 50_000, None).expect("plan");
        let many = plan.chunks.len() as u64;
        let head = a.engine.sign_stream_sth(&sid, &plan.leaves(), many).await;
        let public = FileBody::Public {
            format: "application/octet-stream",
            name: "big.bin",
            codec: None,
        };
        let address = FileAddress::Stream(&sid);
        let row = file_row(&a.pen, address, plan.size, None, &public, &of_a.facts(at));
        let row = sign(&a, &row.expect("file row").draft).await;
        put(&b.engine, &row, "a file").await;
        let mut blobs = vec![plan.manifest_sha256];
        blobs.extend(
            plan.chunks
                .iter()
                .map(|c| <[u8; 32]>::from(Sha256::digest(c))),
        );
        if !its_bytes {
            return (row, blobs, sid);
        }
        let (its, head) = (id(&row), head.expect("head"));
        let kept = b.engine.put_file_manifest(&its, &plan.manifest, &head);
        kept.await.expect("manifest");
        for (n, c) in plan.chunks.iter().enumerate() {
            let put = b.engine.put_file_chunk(&id(&row), n as u64, c).await;
            put.expect("chunk");
        }
        (row, blobs, sid)
    };
    let (row, blobs, sid) = holds(bytes(1), 2000, true).await;
    let second_has_bytes = case != "another size" && !case.starts_with("damaged");
    let (other, its, its_sid) = holds(second, 2100, second_has_bytes).await;
    let damaged = case.strip_prefix("damaged ");
    let mut key = vec![];
    if let Some(space) = damaged {
        let keys = below(&b).for_tests().fact_keys(space).await;
        key = keys.expect("keys").swap_remove(0);
    }
    if case.starts_with("the same") {
        let below = below(&b).for_tests();
        let of_it = Sha256::digest(&its_sid);
        let mut lost = 0;
        for space in [
            "DAG_CHUNK",
            "DAG_OF_CHUNK",
            "DAG_OF_STREAM",
            "STREAM_CHUNK",
            "STREAM_OF_CHUNK",
            "STREAM_COUNT",
            "STREAM_HEAD",
        ] {
            for key in below.fact_keys(space).await.expect("keys") {
                if key.windows(32).any(|k| k == &of_it[..]) {
                    below.delete_fact(space, &key).await.expect("lost");
                    lost += 1;
                }
            }
        }
        assert!(lost > 4 * (blobs.len() - 1), "{lost}");
    }
    b.engine = person(&dsn_of_none()).await.engine;
    let store = folder.path().join("store");
    if damaged.is_some() {
        // the index is kept, and it still has the key
        let index = std::fs::read(store.join("index")).expect("the index");
        assert!(for_tests::lose_fact(&store, &key).expect("damaged") > 0);
        std::fs::write(store.join("index"), index).expect("the index");
    } else if case != "no loss said" {
        for_tests::say_facts_were_lost(&store).expect("said");
    }
    b.engine = person(&dsn).await.engine;
    // where all goes, or all stays, nothing else shows what was done to the store
    let news = b.engine.store_news().expect("news");
    let said = damaged.is_none() && case != "no loss said";
    assert_eq!(news.records_lost, said, "{case}");
    if damaged == Some("DAG_CHUNK") {
        let link = below(&b).for_tests().fact("DAG_CHUNK", &key).await;
        assert!(link.is_err(), "{case}: {link:?}");
    }
    let keys = b.engine.set_local_device_keys(Default::default()).await;
    keys.expect("device keys");

    if damaged.is_some() {
        let given = offered(&b, &a, &sid, &blobs[1]).await;
        // nothing but this node's own receipt is wanting
        let no_head = given.starts_with("Error: ") || given.starts_with("Refuse(");
        assert!(
            given == "Wait(OwnReceipt)" || no_head && case == "damaged STREAM_HEAD",
            "{case}: {given}"
        );
    }
    let target = Retraction {
        target_statement: &row,
        head: &of_a.head,
        voice: RoomVoice::Public,
        asserted_at_ms: 2200,
    };
    let w = content_withdraw(&a.pen, &target).expect("withdrawal");
    put(&b.engine, &sign(&a, &w).await, "the withdrawal").await;
    let swept = b.engine.withdrawal_sweep().await.expect("sweep");
    let held = async |blobs: &[[u8; 32]]| {
        let held = b.engine.has_blobs(blobs).await.expect("held");
        held.into_iter().filter(|h| *h).count()
    };
    let left = b.engine.bytes_left().await.expect("list");
    let waiting = b.engine.store_news().expect("news").waiting;
    let waits: Vec<_> = waiting.iter().map(|w| w.read).collect();
    if let Some(space) = damaged {
        for sha in &blobs {
            let given = offered(&b, &a, &sid, sha).await;
            let no = given.starts_with("Refuse(") || given.starts_with("Error: ");
            assert!(no, "{case}: {given}");
        }
        let news = b.engine.store_news().expect("news");
        assert_eq!(swept.failed, 0, "{case}: {:?}", news.unfinished);
        // whose stream the file is of is known without this one, so nobody has to hear of it
        let met = news.damaged.iter().any(|d| d.kind == space);
        assert!(met || space == "DAG_CHUNK", "{case}");
        assert_eq!(news.unfinished.len(), 0, "{case}");
        if space != "DAG_CHUNK" {
            // said of each: nobody knows whose the stream is, or whether another file has this one chunk
            let named: BTreeSet<_> = left.iter().map(|l| l.sha256).collect();
            let (why, many) = match space {
                "STREAM_HEAD" => {
                    let stream = sid.clone();
                    (WhyLeft::NobodyKnowsWhoseStream { stream }, blobs.len())
                }
                _ => (WhyLeft::ADamagedRecordHidesIt, 1),
            };
            assert_eq!(named.len(), many, "{case}");
            assert!(named.iter().all(|sha| blobs.contains(sha)), "{case}");
            assert_eq!(held(&blobs).await, many, "{case}: the others go");
            for one in &left {
                assert_eq!(one.why, why, "{case}");
                let gone = b.engine.delete_bytes_left(&one.sha256).await;
                assert!(gone.expect("delete"));
            }
            assert_eq!(b.engine.bytes_left().await.expect("list"), []);
            assert_eq!(held(&blobs).await, 0, "{case}");
            return;
        }
    }
    if !case.starts_with("the same") {
        assert_eq!((left, waits), (vec![], vec![]), "{case}");
        let stay = if case == "no loss said" {
            blobs.len()
        } else {
            0
        };
        assert_eq!(held(&blobs).await, stay, "{case}");
        if case == "another file of the size" {
            assert_eq!(held(&its).await, its.len(), "{case}");
        }
        return;
    }
    assert_eq!(left.len(), blobs.len(), "the chunks and their list");
    let row = id(&other).0;
    for one in &left {
        assert_eq!(one.why, WhyLeft::AnotherFileMayHaveThem { row });
    }
    let name = "bytes of a file left: another file of the same size may have them";
    assert_eq!(waits, [name]);
    assert_eq!(held(&blobs).await, blobs.len());
    assert_eq!(
        left.last().map(|l| l.sha256),
        Some(blobs[0]),
        "the list last"
    );
    if case == "the same, and its list goes first" {
        let gone = b.engine.delete_bytes_left(&blobs[0]).await;
        assert!(gone.expect("delete"));
        b.engine.withdrawal_sweep().await.expect("sweep");
    } else {
        for one in &left {
            let gone = b.engine.delete_bytes_left(&one.sha256).await;
            assert!(gone.expect("delete"));
        }
    }
    assert_eq!(held(&blobs).await, 0);
}

fn dsn_of_none() -> String {
    "sqlite::memory:".to_owned()
}

/// Run on a big stack: a debug build's scene does not fit a test thread's.
fn big(test: impl std::future::Future<Output = ()> + Send + 'static) {
    let run = move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_stack_size(64 << 20)
            .build();
        runtime.expect("runtime").block_on(Box::pin(test));
    };
    let thread = std::thread::Builder::new().stack_size(256 << 20).spawn(run);
    thread.expect("thread").join().expect("the test body");
}

#[test]
fn where_no_other_row_names_them_they_go() {
    big(withdrawn_words("none"));
}

#[test]
fn where_the_other_row_is_whole_they_are_its() {
    big(withdrawn_words("whole"));
}

#[test]
fn where_the_other_row_is_damaged_they_wait_until_it_is_judged() {
    big(withdrawn_words("damaged, and judged"));
}

#[test]
fn where_the_damaged_row_comes_again_they_are_its() {
    big(withdrawn_words("damaged, and offered again"));
}

#[test]
fn where_the_row_that_came_again_is_withdrawn_too_they_go() {
    big(withdrawn_words("damaged, offered again, and withdrawn"));
}

#[test]
fn a_file_waits_where_nobody_knows_whose_stream_it_is() {
    big(withdrawn_file(true));
}

#[test]
fn a_file_stays_its_producers_where_other_records_are_lost() {
    big(withdrawn_file(false));
}

#[test]
fn a_damaged_record_keeps_the_words_and_nothing_waits() {
    big(withdrawn_words_and_a_lost_record("damaged"));
}

#[test]
fn where_another_record_is_damaged_they_go() {
    big(withdrawn_words_and_a_lost_record("another is damaged"));
}

#[test]
fn where_nobody_knows_what_was_lost_a_row_that_states_them_keeps_them() {
    big(withdrawn_words_and_a_lost_record("nobody knows, judged"));
}

#[test]
fn where_nobody_knows_a_quote_looks_the_same() {
    big(withdrawn_words_and_a_lost_record("nobody knows, a quote"));
}

#[test]
fn where_nobody_knows_and_both_are_withdrawn_they_go() {
    big(withdrawn_words_and_a_lost_record(
        "nobody knows, both withdrawn",
    ));
}

#[test]
fn where_nobody_knows_and_no_row_states_them_they_go() {
    big(withdrawn_words_and_a_lost_record(
        "nobody knows, no other row",
    ));
}

#[test]
fn where_no_loss_is_said_they_go() {
    big(withdrawn_words_and_a_lost_record("no loss said"));
}

#[test]
fn where_nobody_knows_and_the_row_is_offered_again_they_are_its() {
    big(withdrawn_words_and_a_lost_record(
        "nobody knows, offered again",
    ));
}

#[test]
fn where_facts_were_lost_a_second_row_of_the_same_file_keeps_its_bytes() {
    big(a_file_posted_twice("the same"));
}

#[test]
fn where_no_loss_is_said_the_second_stream_of_the_same_file_keeps_its_bytes() {
    big(a_file_posted_twice("no loss said"));
}

#[test]
fn a_file_of_another_size_keeps_nothing() {
    big(a_file_posted_twice("another size"));
}

#[test]
fn a_file_that_has_a_list_of_its_own_keeps_nothing() {
    big(a_file_posted_twice("another file of the size"));
}

#[test]
fn where_the_list_of_a_file_is_judged_first_the_sweep_takes_the_rest() {
    big(a_file_posted_twice("the same, and its list goes first"));
}

/// The withdrawal goes on to the bytes, and they are named one by one until somebody has judged.
#[test]
fn a_file_whose_head_is_damaged_waits_by_name_when_it_is_withdrawn() {
    big(a_file_posted_twice("damaged STREAM_HEAD"));
}

/// The way back from the chunk still says that it is of the stream, so the withdrawal comes to it.
#[test]
fn a_chunk_whose_place_is_damaged_waits_by_name() {
    big(a_file_posted_twice("damaged STREAM_CHUNK"));
}

#[test]
fn a_chunk_whose_way_back_is_damaged_waits_by_name() {
    big(a_file_posted_twice("damaged STREAM_OF_CHUNK"));
}

#[test]
fn a_file_with_a_damaged_link_goes_when_it_is_withdrawn() {
    big(a_file_posted_twice("damaged DAG_CHUNK"));
}
