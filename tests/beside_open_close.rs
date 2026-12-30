//! Two made scenes about the end of a takedown, the same on SQLite and on the
//! new store (CIRISPersist#1389, step 2). Nothing here decides who may do what:
//! what each store answers is written down and compared with what SQLite
//! answered.
//!
//! Run it twice: with `--features sqlite` it is SQLite, with
//! `--features sqlite,ceg-under-test` the same addresses open the new store.
//! There the disk can be told to refuse a delete; SQLite cannot be, so where a
//! scene has a refusal it is on the new store alone, and the test says what
//! that changes.
#![cfg(feature = "sqlite")]

#[cfg(feature = "ceg-under-test")]
#[path = "common/on_disk.rs"]
mod on_disk;
#[allow(unused_macros)]
#[path = "common/unread_world.rs"]
mod world;

use ciris_persist::ask::blobs::{may_serve, MayServe};
use ciris_persist::ask::disclosures::Fetched;
use ciris_persist::ask::produce::{
    content_withdraw, file_row, found_room, further_voice, reconsideration, takedown_notice,
    ContentFacts, FileAddress, FileBody, Founder, Founding, GroupKind, Reconsideration, Retraction,
    RoomVoice, TakedownNotice,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::erasable;
use sha2::Digest as _;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, Once};
use world::{person, put, sign, Person};

/// The system's clock, some days on.
struct Days;
static ON: AtomicI64 = AtomicI64::new(0);

impl ciris_persist::host::clock::Clock for Days {
    fn now(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc::now() + chrono::Duration::days(ON.load(Ordering::SeqCst))
    }
    fn monotonic(&self) -> std::time::Duration {
        ciris_persist::host::clock::SystemClock.monotonic()
    }
}

fn day(n: i64) {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        ciris_persist::host::clock::install(Arc::new(Days));
    });
    ON.store(n, Ordering::SeqCst);
}

/// The scenes move one clock.
static ONE: Mutex<()> = Mutex::new(());

fn id(st: &[u8]) -> RowId {
    RowId::of_statement(st).expect("row id")
}

/// How the delete is refused, on the new store.
#[derive(Clone, Copy, Debug)]
enum Refused {
    /// The disk takes writes and no removal of bytes.
    BytesStay,
    /// The disk takes nothing.
    Full,
}

/// A room on `b`'s node: `a` takes down, `r` reviews, `c` has posted a file.
struct Scene {
    a: Person,
    r: Person,
    c: Person,
    b: Person,
    group: String,
    head: [u8; 32],
    file: Vec<u8>,
    digest: [u8; 32],
    notice: RowId,
    home: tempfile::TempDir,
}

impl Scene {
    /// Its file is taken down, and the window of the notice has passed.
    async fn new() -> Scene {
        day(0);
        let home = tempfile::tempdir().expect("a folder");
        let node = format!("sqlite:///{}", home.path().join("node.db").display());
        const M: &str = "sqlite::memory:";
        let (a, r) = (person(M).await, person(M).await);
        let (c, b) = (person(M).await, person(&node).await);
        // As a host does: without its device's keys a node cuts no withdrawn row.
        let keys = b.engine.set_local_device_keys(Default::default());
        keys.await.expect("device keys");
        for p in [&a, &r, &c, &b] {
            put(&b.engine, &p.record, "a key record").await;
        }
        let members = [&a, &r, &c, &b];
        let founder = |p: &&Person| Founder {
            key: p.pen.iss.clone(),
            role: None,
        };
        let founders: Vec<Founder> = members.iter().map(founder).collect();
        let (of_a, of_r) = ([a.pen.iss.as_str()], [r.pen.iss.as_str()]);
        let f = found_room(
            &a.pen,
            &Founding {
                kind: GroupKind::Community,
                name: "takedowns",
                founders: &founders,
                duty_holders: &[("moderate", &of_a), ("takedown", &of_a), ("review", &of_r)],
                consensus_protocol: "majority",
                founded_at_ms: 1000,
                nonce: &world::fresh(),
                membership: None,
                cites: &[],
                voice: None,
            },
        )
        .expect("a room");
        let st = sign(&a, &f.draft).await;
        put(&b.engine, &st, "a founding").await;
        for p in &members[1..] {
            let voice = sign(p, &further_voice(&st, &p.pen).expect("voice")).await;
            put(&b.engine, &voice, "another founder").await;
        }
        let mut s = Scene {
            a,
            r,
            c,
            b,
            group: f.group.clone(),
            head: id(&st).0,
            file: Vec::new(),
            digest: [0; 32],
            notice: id(&st),
            home,
        };
        s.posts().await;
        s.takes_down().await;
        day(31);
        s
    }

    async fn posts(&mut self) {
        let bytes: Vec<u8> = b"SOME BYTES "
            .iter()
            .copied()
            .cycle()
            .take(20_000)
            .collect();
        self.digest = sha2::Sha256::digest(&bytes).into();
        let public = FileBody::Public {
            format: "text/plain",
            name: "ITS NAME",
            codec: None,
        };
        let address = format!("sha256:{}", hex::encode(self.digest));
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &self.group,
            head: &self.head,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: 2_000,
        };
        let address = FileAddress::Digest(&address);
        let d = file_row(&self.c.pen, address, 20_000, None, &public, &facts).expect("a file");
        let bare = sign(&self.c, &d.draft).await;
        let shown = erasable::with_disclosures(&bare, &d.disclosures.disclosures);
        put(&self.b.engine, &shown.expect("with its name"), "a file").await;
        let kept = self.b.engine.put_file_bytes(&id(&bare), &bytes).await;
        kept.expect("the bytes are kept");
        self.file = bare;
    }

    async fn takes_down(&mut self) {
        let by = &self.a.pen;
        let d = takedown_notice(
            by,
            &TakedownNotice {
                // Thirty days.
                legal_basis: "community_standards",
                kind: GroupKind::Community,
                group: &self.group,
                head: &self.head,
                content_row: &id(&self.file).0,
                content_sha256: &self.digest,
                content_holders: &[by.iss.as_str()],
                claimant: &by.iss,
                jurisdiction: "US",
                good_faith_statement: "made by a test",
                claim_text: "made by a test",
                counter_notice_channel: None,
                expires_at_ms: None,
                voice: RoomVoice::Public,
                asserted_at_ms: 2_100,
            },
        );
        let st = sign(&self.a, &d.expect("a notice")).await;
        self.notice = put(&self.b.engine, &st, "a notice").await;
        let done = self.b.engine.takedown_tombstone(&self.notice).await;
        assert!(done.expect("the notice counts").tombstoned);
    }

    /// The reviewer lifts the notice.
    async fn lifts(&self) {
        let d = reconsideration(
            &self.r.pen,
            &Reconsideration {
                grounds: "procedural_error",
                outcome: Some("reversed"),
                kind: GroupKind::Community,
                group: &self.group,
                head: Some(&self.head),
                notice: &self.notice.0,
                voice: RoomVoice::Public,
                asserted_at_ms: 2_200,
            },
        );
        let st = sign(&self.r, &d.expect("a ruling")).await;
        put(&self.b.engine, &st, "a ruling").await;
    }

    /// The author withdraws the file; what erases it is the engine's own door.
    async fn withdraws(&self) -> String {
        let d = content_withdraw(
            &self.c.pen,
            &Retraction {
                target_statement: &self.file,
                head: &self.head,
                voice: RoomVoice::Public,
                asserted_at_ms: 2_300,
            },
        );
        let st = sign(&self.c, &d.expect("a withdrawal")).await;
        put(&self.b.engine, &st, "a withdrawal").await;
        let swept = self.b.engine.withdrawal_sweep().await;
        if swept.is_ok() { "swept" } else { "refused" }.to_owned()
    }

    /// Refuse deletes from now on, or no more. Whether this store can.
    #[allow(clippy::unused_self)]
    fn refuses(&self, how: Refused, on: bool) -> bool {
        #[cfg(feature = "ceg-under-test")]
        if let ciris_persist::BackendDispatch::Ceg(b) = self.b.engine.backend() {
            match how {
                Refused::BytesStay => b.for_tests().bytes_stay(on),
                Refused::Full => b.for_tests().disk_is_full(on),
            }
            return true;
        }
        let _ = (how, on);
        false
    }

    /// The host asks for the end of the takedown.
    async fn asks_for_the_end(&self) -> String {
        let done = self.b.engine.purge_finalize(&self.notice.hex()).await;
        done.map_or_else(
            |_| "refused".into(),
            |d| {
                let deleted = if d.destroyed() {
                    "deleted"
                } else {
                    "deleted nothing"
                };
                let void = if d.voided { "void" } else { "not void" };
                let before = if d.already_finalized {
                    ", final before"
                } else {
                    ""
                };
                format!("{void}, {deleted}{before}")
            },
        )
    }

    async fn is_final(&self) -> bool {
        let dir = self.b.engine.federation_directory();
        let header = dir.purge_execution(&self.notice.hex()).await;
        header
            .expect("a read")
            .expect("held")
            .finalized_at
            .is_some()
    }

    /// What there is of the file, and who is given it.
    async fn stands(&self) -> String {
        let (e, to) = (&self.b.engine, &self.r.pen.iss);
        let dir = e.federation_directory();
        let row = id(&self.file);
        let bytes = match e.backend() {
            ciris_persist::BackendDispatch::Sqlite(b) => {
                ciris_persist::ask::blobs::has(b.as_ref(), &[self.digest]).await
            }
            #[cfg(feature = "ceg")]
            ciris_persist::BackendDispatch::Ceg(b) => {
                ciris_persist::ask::blobs::has(b.as_ref(), &[self.digest]).await
            }
        };
        let serves = may_serve(dir.as_ref(), to, &row, &self.digest).await;
        let name = match e.fetch_disclosures(to, &row).await.expect("a read") {
            Fetched::Disclosed(s) if !s.disclosures.is_empty() => "given",
            _ => "not given",
        };
        let is = |yes: bool, a: &'static str, b: &'static str| if yes { a } else { b };
        format!(
            "{}, bytes {} and {}, name {name}",
            is(self.is_final().await, "final", "open"),
            is(bytes.expect("a read")[0], "here", "gone"),
            is(
                serves.expect("a read") == MayServe::Yes,
                "served",
                "not served"
            ),
        )
    }

    /// Whether the bytes lie in a file of the new store; `None` on SQLite.
    fn on_disk(&self) -> Option<bool> {
        #[cfg(feature = "ceg-under-test")]
        let found = {
            let found = on_disk::found_on_disk(self.home.path(), &[b"SOME BYTES SOME".to_vec()]);
            Some(!found.is_empty())
        };
        #[cfg(not(feature = "ceg-under-test"))]
        let found = {
            let _ = &self.home;
            None
        };
        found
    }

    async fn sweeps(&self) {
        let e = &self.b.engine;
        e.takedown_sweep().await.expect("a sweep of takedowns");
    }
}

fn big<F: std::future::Future<Output = ()>>(f: impl FnOnce() -> F + Send + 'static) {
    let run = move || {
        let _one = ONE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        rt.expect("a runtime").block_on(f());
        day(0);
    };
    let t = std::thread::Builder::new().stack_size(64 << 20).spawn(run);
    t.expect("a thread")
        .join()
        .unwrap_or_else(|e| std::panic::resume_unwind(e));
}

const NEW: bool = cfg!(feature = "ceg-under-test");
const GONE: &str = "bytes gone and not served, name not given";
const ALL_HERE: &str = "bytes here and served, name given";

/// A takedown is lifted while its close was asked for and is still open, and
/// once more before anybody asked. One sweep follows, then the host asks again.
///
/// Nothing is deleted after the lift, on neither store, and both end it. Where the
/// new store's disk refused, SQLite had deleted: there the bytes are gone for good,
/// and here what the disk did not take is served again. Where the disk took no write
/// at all, the store could not note that its end was asked for: the host asks again.
#[test]
fn a_takedown_is_lifted_while_its_close_is_open() {
    big(|| async {
        let mut left_open = 0;
        for how in [Refused::BytesStay, Refused::Full] {
            for before in [false, true] {
                let at = format!("{how:?}, lifted before the asking: {before}");
                let s = Scene::new().await;
                if before {
                    s.lifts().await;
                }
                let refuses = s.refuses(how, true);
                assert_eq!(refuses, NEW, "the new store alone can refuse");
                let asked = s.asks_for_the_end().await;
                // A lifted notice deletes nothing, so only a disk that takes no
                // write at all stops its close.
                let open = refuses && (!before || matches!(how, Refused::Full));
                assert_eq!(!s.is_final().await, open, "{at}: {asked}");
                left_open += u32::from(open);
                let expected = match (before, open) {
                    (_, true) => "refused",
                    (true, false) => "void, deleted nothing",
                    (false, false) => "not void, deleted",
                };
                assert_eq!(asked, expected, "{at}");
                if !before {
                    let is = s.stands().await;
                    let bytes = if refuses { "here" } else { "gone" };
                    let expected = format!("bytes {bytes} and not served, name not given");
                    assert!(is.ends_with(&expected), "{at}: {is}");
                }
                if refuses {
                    assert_eq!(s.on_disk(), Some(true), "{at}");
                }

                s.refuses(how, false);
                if !before {
                    s.lifts().await;
                }
                // What was left of it, and is left from here on.
                let left = match (before, refuses, how) {
                    (true, ..) | (_, true, Refused::Full) => ALL_HERE,
                    // The name went with the first delete that the store wrote down.
                    (_, true, Refused::BytesStay) => "bytes here and served, name not given",
                    (_, false, _) => "bytes gone and served, name not given",
                };
                let now = |is: &str| is.split_once(", ").expect("two parts").1.to_owned();
                assert_eq!(now(&s.stands().await), left, "{at}: lifted");
                s.sweeps().await;
                let noted = !(open && before);
                assert_eq!(s.is_final().await, noted, "{at}: after one sweep");
                assert_eq!(now(&s.stands().await), left, "{at}: after one sweep");
                let again = s.asks_for_the_end().await;
                assert!(again.contains("deleted nothing"), "{at}: {again}");
                assert!(s.is_final().await, "{at}");
                assert_eq!(now(&s.stands().await), left, "{at}: at the end");
            }
        }
        assert_eq!(left_open, if NEW { 3 } else { 0 }, "closes left open");
    });
}

/// A purge whose end nobody asked for: its window has passed, the author
/// withdraws the same file, and the disk refuses the delete of the withdrawal
/// once. The withdrawal takes the bytes; no sweep ends the purge, on neither
/// store. The host's word does.
#[test]
fn a_purge_whose_end_nobody_asked_for_stays_open() {
    big(|| async {
        let s = Scene::new().await;
        let refuses = s.refuses(Refused::BytesStay, true);
        s.withdraws().await;
        assert_eq!(s.stands().await, format!("open, {GONE}"));
        let refused = refuses && s.on_disk() == Some(true);
        assert_eq!(refused, NEW, "the delete was refused on the new store");
        s.refuses(Refused::BytesStay, false);
        for _ in 0..2 {
            s.sweeps().await;
            let swept = s.b.engine.withdrawal_sweep().await;
            swept.expect("a sweep of withdrawals");
            assert_eq!(s.stands().await, format!("open, {GONE}"));
            assert_ne!(s.on_disk(), Some(true), "the bytes are deleted by now");
        }
        assert_eq!(s.asks_for_the_end().await, "not void, deleted nothing");
        assert_eq!(s.stands().await, format!("final, {GONE}"));
    });
}
