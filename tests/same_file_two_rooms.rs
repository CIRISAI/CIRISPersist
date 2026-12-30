//! **The same bytes posted as two files** (CC 3.1.2.1, CC 5.3.3.8): one signer, two public rooms, two file rows, each with a stream
//! of its own. A public file's list of chunks names no stream, so both files have the same list, byte for byte. Each
//! file is to be kept, planned, read and offered by itself.
//!
//! Found from outside on v63.6.2: `put_file_chunk` answered `NoManifest` for the second row. Until v63.9.0 a list belonged to the
//! first stream only; V320 made the stream a part of its key (#1394). On v63.8.0 this file is red, all but the control.
#![cfg(feature = "sqlite")]

#[allow(unused_macros)]
#[path = "common/unread_world.rs"]
mod world;

use ciris_persist::ask::chunks::{plan_file, ChunkOutcome, ManifestOutcome, PlannedFile};
use ciris_persist::ask::produce::{
    content_withdraw, file_row, found_room, further_voice, takedown_notice, ContentFacts,
    FileAddress, FileBody, Founder, Founding, GroupKind, Retraction, RoomVoice, TakedownNotice,
};
use ciris_persist::federation::custody_ack::CustodyState;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::erasable::with_disclosures;
use ciris_persist::present::k5::copy::{LinkFacts, Want};
use ciris_persist::present::k5::planes::LinkShaping;
use ciris_persist::Engine;
use sha2::Digest as _;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use world::{person, put, sign, Person};

const M: &str = "sqlite::memory:";

fn sha(b: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(b).into()
}

struct Room {
    group: String,
    head: [u8; 32],
}

/// A public room of these people, held on the node.
async fn room(node: &Engine, name: &str, members: &[&Person], takes_down: &Person) -> Room {
    let founder = |p: &&Person| Founder {
        key: p.pen.iss.clone(),
        role: None,
    };
    let founders: Vec<Founder> = members.iter().map(founder).collect();
    let me = takes_down.pen.iss.as_str();
    let founding = Founding {
        kind: GroupKind::Community,
        name,
        founders: &founders,
        duty_holders: &[("moderate", &[me]), ("takedown", &[me])],
        consensus_protocol: "majority",
        founded_at_ms: 1000,
        nonce: &world::fresh(),
        membership: None,
        cites: &[],
        voice: None,
    };
    let f = found_room(&members[0].pen, &founding).expect("a room");
    let first = sign(members[0], &f.draft).await;
    put(node, &first, "the founding").await;
    for m in &members[1..] {
        let voice = further_voice(&first, &m.pen).expect("a voice");
        put(node, &sign(m, &voice).await, "another founder").await;
    }
    let head = RowId::of_statement(&first).expect("row id").0;
    Room {
        group: f.group,
        head,
    }
}

struct Posted {
    row: RowId,
    /// The row's statement, and the digest of the file's name, which is hidden in it.
    statement: Vec<u8>,
    name: [u8; 32],
    stream: String,
    plan: PlannedFile,
    /// What the node answered for the list and for each chunk.
    list: ManifestOutcome,
    chunks: Vec<ChunkOutcome>,
}

/// `by` posts these bytes in the room, as the stream `file-<sha256(name)>`, and the node keeps them.
async fn post(node: &Engine, by: &Person, r: &Room, name: &str, bytes: &[u8], at: u64) -> Posted {
    let stream = format!("file-{}", hex::encode(sha(name.as_bytes())));
    let plan = plan_file(&stream, bytes, 10_000, None).expect("plan");
    let (leaves, many) = (plan.leaves(), plan.chunks.len() as u64);
    let head = by.engine.sign_stream_sth(&stream, &leaves, many);
    let head = head.await.expect("a head");
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &r.group,
        head: &r.head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: at,
    };
    let body = FileBody::Public {
        format: "application/octet-stream",
        name: "f.bin",
        codec: None,
    };
    let address = FileAddress::Stream(&stream);
    let row = file_row(&by.pen, address, plan.size, None, &body, &facts).expect("a file row");
    let (statement, name) = (sign(by, &row.draft).await, row.disclosures.digests()[0]);
    let with_its_name = with_disclosures(&statement, &row.disclosures.disclosures);
    let row = put(node, &with_its_name.expect("presented"), "a file row").await;
    let list = node.put_file_manifest(&row, &plan.manifest, &head).await;
    let list = list.expect("the list");
    let mut chunks = vec![];
    for (n, c) in plan.chunks.iter().enumerate() {
        chunks.push(node.put_file_chunk(&row, n as u64, c).await.expect("chunk"));
    }
    Posted {
        row,
        statement,
        name,
        stream,
        plan,
        list,
        chunks,
    }
}

fn link_of(peer: &str, whole_size: u64) -> LinkFacts<String> {
    LinkFacts {
        attributed: Some(peer.to_owned()),
        key_matches_row: true,
        announced: false,
        shaping: LinkShaping::None,
        wants: Want::Bytes,
        whole_size,
    }
}

struct Scene {
    /// Who posts, a member of the first room, a member of the second.
    who: [Person; 3],
    /// Somebody else in both rooms, whose node may be the one that is asked.
    other: Person,
    own_node: bool,
}

impl Scene {
    async fn new(own_node: bool) -> Self {
        let who = [person(M).await, person(M).await, person(M).await];
        let s = Self {
            who,
            other: person(M).await,
            own_node,
        };
        for p in s.who.iter().chain([&s.other]) {
            put(&s.node().engine, &p.record, "a key record").await;
        }
        s
    }

    /// The member of the other room.
    fn stranger(&self, member: &Person) -> &Person {
        match member.pen.iss == self.who[1].pen.iss {
            true => &self.who[2],
            false => &self.who[1],
        }
    }

    fn node(&self) -> &Person {
        match self.own_node {
            true => &self.who[0],
            false => &self.other,
        }
    }

    async fn rooms(&self) -> [Room; 2] {
        let ([by, one, two], other) = (&self.who, &self.other);
        let node = &self.node().engine;
        [
            room(node, "one", &[by, one, other], one).await,
            room(node, "two", &[by, two, other], two).await,
        ]
    }

    /// The node says of each blob of this file that it is here, as the gate asks before it offers one.
    async fn says_here(&self, p: &Posted, at: u64) {
        let node = self.node();
        let mut blobs = vec![p.plan.manifest_sha256];
        blobs.extend(p.plan.chunks.iter().map(|c| sha(c)));
        for blob in blobs {
            let voice = RoomVoice::Public;
            let here = node.engine.own_file_blob_receipt(
                &node.pen,
                &p.row,
                &blob,
                CustodyState::Here,
                voice,
                at,
            );
            let here = sign(node, &here.await.expect("a receipt")).await;
            put(&node.engine, &here, "a receipt").await;
        }
    }

    /// Every word the node has for this file, and that it is the right one.
    async fn is_a_file_by_itself(&self, p: &Posted, bytes: &[u8], member: &Person, what: &str) {
        let node = &self.node().engine;
        let list = p.plan.manifest_sha256;
        assert_eq!(p.list, ManifestOutcome::Stored(list), "{what}: the list");
        assert_eq!(p.chunks.len(), 5, "{what}: every chunk was offered");
        for (outcome, c) in p.chunks.iter().zip(&p.plan.chunks) {
            assert_eq!(*outcome, ChunkOutcome::Stored(sha(c)), "{what}: a chunk");
        }
        let plan = node.file_plan(&p.row).await.expect("plan");
        println!("{what}: file_plan {plan:?}");
        assert!(plan.is_some(), "{what}: file_plan");
        let held = node.file_manifest(&p.row).await.expect("manifest");
        let held = held.map(|m| (m.sha256, m.producer));
        println!("{what}: file_manifest {held:?}");
        let mine = self.who[0].pen.iss.clone();
        assert_eq!(held, Some((list, mine)), "{what}: file_manifest");
        let read = node.read_file(&p.row, &[]).await.expect("read");
        println!("{what}: read_file {:?} bytes", read.as_ref().map(Vec::len));
        assert_eq!(read.as_deref(), Some(bytes), "{what}: read_file");
        let link = link_of(&member.pen.iss, p.plan.size);
        let (me, peer) = (&self.node().pen.iss, &member.pen.iss);
        for blob in [list, sha(&p.plan.chunks[0])] {
            let said = node.may_offer_file_blob(me, peer, &p.stream, &blob, &link, true);
            let said = said.await.expect("the gate").word();
            println!("{what}: may_offer_file_blob {said}");
            assert_eq!(said, "go", "{what}: may_offer_file_blob");
            // the same bytes in their own room open nothing of this one
            let stranger = &self.stranger(member).pen.iss;
            let link = link_of(stranger, p.plan.size);
            let said = node.may_offer_file_blob(me, stranger, &p.stream, &blob, &link, true);
            let said = said.await.expect("the gate").word();
            println!("{what}: to a member of the other room only: {said}");
            assert_ne!(said, "go", "{what}: to a member of the other room");
        }
    }
}

fn some_bytes() -> Vec<u8> {
    "one file for two rooms "
        .bytes()
        .cycle()
        .take(45_000)
        .collect()
}

async fn two_files(second: Vec<u8>, own_node: bool) {
    let s = Scene::new(own_node).await;
    let [one, two] = s.rooms().await;
    let node = &s.node().engine;
    let bytes = some_bytes();
    let first = post(node, &s.who[0], &one, "one", &bytes, 2000).await;
    let again = post(node, &s.who[0], &two, "two", &second, 2100).await;
    for (what, p) in [("first", &first), ("second", &again)] {
        println!("{what}: put_file_manifest {:?}", p.list);
        println!("{what}: put_file_chunk {:?}", p.chunks);
    }
    let same = first.plan.manifest == again.plan.manifest;
    assert_eq!(same, second == bytes, "the lists are the same bytes");
    let both = first.plan.chunks.iter().zip(&again.plan.chunks);
    let shared = both.filter(|(a, b)| a == b).count();
    assert_eq!(shared, if same { 5 } else { 4 }, "chunks that both have");
    for (p, at) in [(&first, 3000), (&again, 3100)] {
        // without its list there is nothing to say it of, and the look below tells
        if matches!(p.chunks[0], ChunkOutcome::Stored(_)) {
            s.says_here(p, at).await;
        }
    }
    s.is_a_file_by_itself(&first, &bytes, &s.who[1], "first")
        .await;
    s.is_a_file_by_itself(&again, &second, &s.who[2], "second")
        .await;
}

/// The system clock, moved by the days a scene sets.
struct Days(AtomicI64);

impl ciris_persist::host::clock::Clock for Days {
    fn now(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc::now() + chrono::Duration::days(self.0.load(Ordering::SeqCst))
    }
    fn monotonic(&self) -> std::time::Duration {
        ciris_persist::host::clock::SystemClock.monotonic()
    }
}

fn day(n: i64) {
    static CLOCK: OnceLock<Arc<Days>> = OnceLock::new();
    let clock = CLOCK.get_or_init(|| {
        let clock = Arc::new(Days(AtomicI64::new(0)));
        ciris_persist::host::clock::install(clock.clone());
        clock
    });
    clock.0.store(n, Ordering::SeqCst);
}

/// What the node has and says of a file: how many of its blobs are held, its list, its plan, whether it can be read whole, and
/// the gate's word for the list and for a chunk, asked by a member of its room.
async fn answers(s: &Scene, p: &Posted, member: &Person) -> [String; 6] {
    let node = &s.node().engine;
    let mut blobs = vec![p.plan.manifest_sha256];
    blobs.extend(p.plan.chunks.iter().map(|c| sha(c)));
    let held = node.has_blobs(&blobs).await.expect("held");
    let list = node.file_manifest(&p.row).await.expect("manifest");
    let plan = node.file_plan(&p.row).await.expect("plan");
    // a file that is taken down can be refused by an error too
    let read = node.read_file(&p.row, &[]).await;
    let whole = matches!(read, Ok(Some(bytes)) if bytes == p.plan.chunks.concat());
    let link = link_of(&member.pen.iss, p.plan.size);
    let (me, peer) = (&s.node().pen.iss, &member.pen.iss);
    let mut offers = vec![];
    for (blob, held) in blobs.iter().zip(&held).take(2) {
        let said = node.may_offer_file_blob(me, peer, &p.stream, blob, &link, *held);
        offers.push(said.await.expect("the gate").word().to_string());
    }
    [
        held.iter().filter(|h| **h).count().to_string(),
        list.is_some().to_string(),
        plan.is_some().to_string(),
        whole.to_string(),
        offers.remove(0),
        offers.remove(0),
    ]
}

const WHOLE: [&str; 6] = ["6", "true", "true", "true", "go", "go"];

/// One of the two postings ends: by its author, or by its room, at once or after the window. The other is whole at each step, and
/// answers as before; and when it ends too, nothing is left. `which`: the one that ends first.
async fn one_ends(how: &str, which: usize) {
    let s = Scene::new(false).await;
    let engine = &s.node().engine;
    let keys = engine.set_local_device_keys(Default::default()).await;
    keys.expect("device keys");
    let rooms = s.rooms().await;
    let mut posted = vec![];
    for (n, name) in ["one", "two"].into_iter().enumerate() {
        let at = 2000 + 100 * n as u64;
        let p = post(engine, &s.who[0], &rooms[n], name, &some_bytes(), at).await;
        assert!(
            matches!(p.chunks[0], ChunkOutcome::Stored(_)),
            "{name}: {:?}",
            p.chunks
        );
        s.says_here(&p, at + 1000).await;
        posted.push(p);
    }
    let look = async |what: &str, n: usize| {
        let said = answers(&s, &posted[n], &s.who[n + 1]).await;
        println!(
            "{how}, {} ends | {what} | {} | {}",
            ["one", "two"][which],
            ["one", "two"][n],
            said.join(" | ")
        );
        said
    };
    let ends = async |n: usize, at: u64| {
        let (p, r) = (&posted[n], &rooms[n]);
        if how == "withdrawn" {
            let target = Retraction {
                target_statement: &p.statement,
                head: &r.head,
                voice: RoomVoice::Public,
                asserted_at_ms: at,
            };
            let by = &s.who[0];
            let w = content_withdraw(&by.pen, &target).expect("a withdrawal");
            put(engine, &sign(by, &w).await, "a withdrawal").await;
            engine.withdrawal_sweep().await.expect("sweep");
            return None;
        }
        let by = &s.who[n + 1];
        let holders = [by.pen.iss.as_str()];
        let notice = TakedownNotice {
            legal_basis: match how {
                "taken down at once" => "ncmec_csam",
                _ => "community_standards",
            },
            kind: GroupKind::Community,
            group: &r.group,
            head: &r.head,
            content_row: &p.row.0,
            content_sha256: &p.name,
            content_holders: &holders,
            claimant: &by.pen.iss,
            jurisdiction: "US",
            good_faith_statement: "in good faith",
            claim_text: "breaks the room's standards",
            counter_notice_channel: None,
            expires_at_ms: None,
            voice: RoomVoice::Public,
            asserted_at_ms: at,
        };
        let notice = takedown_notice(&by.pen, &notice).expect("a notice");
        let notice = put(engine, &sign(by, &notice).await, "a notice").await;
        engine
            .takedown_tombstone(&notice)
            .await
            .expect("carried out");
        Some(notice)
    };
    for n in [0, 1] {
        assert_eq!(look("before", n).await, WHOLE);
    }
    let other = 1 - which;
    let notice = ends(which, 4000).await;
    let after_a_window = how == "taken down with a window";
    if after_a_window {
        let waits = ["6", "false", "true", "false", "wait_row", "wait_row"];
        assert_eq!(look("in the window", which).await, waits);
        assert_eq!(look("in the window", other).await, WHOLE);
        day(31);
        let notice = hex::encode(notice.expect("a notice").0);
        engine.purge_finalize(&notice).await.expect("finalized");
    }
    // Its bytes are the other one's now. Nobody is given them for this one. A withdrawn file its own host can still read.
    let ended = match how {
        "withdrawn" => ["6", "true", "true", "true", "withdrawn", "withdrawn"],
        _ => ["6", "false", "true", "false", "taken_down", "taken_down"],
    };
    assert_eq!(look("ended", which).await, ended);
    assert_eq!(look("ended", other).await, WHOLE);
    day(0);
    let notice = ends(other, 5000).await;
    if after_a_window {
        day(31);
        let notice = hex::encode(notice.expect("a notice").0);
        engine.purge_finalize(&notice).await.expect("finalized");
    }
    for n in [0, 1] {
        assert_eq!(look("both ended", n).await[0], "0", "nothing is left");
    }
    day(0);
}

/// Run on a big stack: a debug build's scene does not fit a test thread's.
fn big(test: impl std::future::Future<Output = ()> + Send + 'static) {
    // one at a time where a process runs several: they share the clock
    static ONE: Mutex<()> = Mutex::new(());
    let _alone = ONE.lock().unwrap_or_else(PoisonError::into_inner);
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
fn the_same_bytes_as_two_files_on_the_producers_node() {
    big(two_files(some_bytes(), true));
}

#[test]
fn the_same_bytes_as_two_files_on_another_node() {
    big(two_files(some_bytes(), false));
}

/// The control: the second file only begins alike, so it has a list of its own.
#[test]
fn two_files_that_begin_alike() {
    let mut second = some_bytes();
    *second.last_mut().expect("bytes") ^= 1;
    big(two_files(second, true));
}

#[test]
fn its_authors_end_of_one_leaves_the_other_whole() {
    big(one_ends("withdrawn", 0));
    big(one_ends("withdrawn", 1));
}

#[test]
fn a_takedown_at_once_of_one_leaves_the_other_whole() {
    big(one_ends("taken down at once", 0));
    big(one_ends("taken down at once", 1));
}

#[test]
fn a_takedown_with_a_window_of_one_leaves_the_other_whole() {
    big(one_ends("taken down with a window", 0));
    big(one_ends("taken down with a window", 1));
}

// ---- the doors that take a blob in steps

/// The second file by [`Engine::begin_blob`]: its chunks are here for the first file, and are still taken for the second.
async fn in_steps() {
    use ciris_persist::engine::piece_doors::{Begun, Received, Wrote};
    let s = Scene::new(true).await;
    let [one, two] = s.rooms().await;
    let (node, by) = (&s.node().engine, &s.who[0]);
    let bytes = some_bytes();
    post(node, by, &one, "one", &bytes, 2000).await;
    let stream = format!("file-{}", hex::encode(sha(b"two")));
    let plan = plan_file(&stream, &bytes, 10_000, None).expect("plan");
    let (leaves, many) = (plan.leaves(), plan.chunks.len() as u64);
    let head = by.engine.sign_stream_sth(&stream, &leaves, many);
    let head = head.await.expect("a head");
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &two.group,
        head: &two.head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: 2100,
    };
    let body = FileBody::Public {
        format: "application/octet-stream",
        name: "f.bin",
        codec: None,
    };
    let address = FileAddress::Stream(&stream);
    let row = file_row(&by.pen, address, plan.size, None, &body, &facts).expect("a file row");
    let row = put(node, &sign(by, &row.draft).await, "a file row").await;
    let list = node.put_file_manifest(&row, &plan.manifest, &head).await;
    println!("in steps: put_file_manifest {list:?}");
    for (n, c) in plan.chunks.iter().enumerate() {
        let begun = node.begin_blob(&row, &sha(c), c.len() as u64).await;
        let Begun::Receiver(mut to) = begun.expect("begin") else {
            panic!("chunk {n} is not taken")
        };
        let taken = to.write(c).await.expect("write");
        assert_eq!(taken, Wrote::Taken { missing: 0 });
        let kept = to.finish().await.expect("finish");
        println!("in steps: finish {kept:?}");
        let here = vec![(n as u64, ChunkOutcome::Stored(sha(c)))];
        assert_eq!(kept, Received::Chunk(here));
    }
    let read = node.read_file(&row, &[]).await.expect("read");
    assert_eq!(read.as_deref(), Some(&bytes[..]));
}

#[test]
fn the_same_bytes_as_two_files_in_steps() {
    big(in_steps());
}
