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
    file_row, found_room, further_voice, ContentFacts, FileAddress, FileBody, Founder, Founding,
    GroupKind, RoomVoice,
};
use ciris_persist::federation::custody_ack::CustodyState;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::present::k5::copy::{LinkFacts, Want};
use ciris_persist::present::k5::planes::LinkShaping;
use ciris_persist::Engine;
use sha2::Digest as _;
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
async fn room(node: &Engine, name: &str, members: &[&Person]) -> Room {
    let founder = |p: &&Person| Founder {
        key: p.pen.iss.clone(),
        role: None,
    };
    let founders: Vec<Founder> = members.iter().map(founder).collect();
    let founding = Founding {
        kind: GroupKind::Community,
        name,
        founders: &founders,
        duty_holders: &[],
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
    let row = put(node, &sign(by, &row.draft).await, "a file row").await;
    let list = node.put_file_manifest(&row, &plan.manifest, &head).await;
    let list = list.expect("the list");
    let mut chunks = vec![];
    for (n, c) in plan.chunks.iter().enumerate() {
        chunks.push(node.put_file_chunk(&row, n as u64, c).await.expect("chunk"));
    }
    Posted {
        row,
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
            room(node, "one", &[by, one, other]).await,
            room(node, "two", &[by, two, other]).await,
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
