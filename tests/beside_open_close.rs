//! Two made scenes about the end of a takedown, the same on SQLite and on the
//! new store (CIRISPersist#1389, step 2). Nothing here decides who may do what:
//! what each store answers is written down and compared with what SQLite
//! answered.
//!
//! Run it twice: with `--features sqlite` it is SQLite, with
//! `--features sqlite,ceg-under-test` the same addresses open the new store.
//! On both the disk is made to refuse: the delete of the file's bytes alone, or
//! every write. On SQLite a trigger and `query_only` do that, on the new store
//! the switches it has for tests.
#![cfg(feature = "sqlite")]

#[cfg(feature = "ceg-under-test")]
#[path = "common/on_disk.rs"]
mod on_disk;
#[cfg(all(feature = "scrub", feature = "test-anchor"))]
#[path = "beside/traces.rs"]
mod traces;
#[allow(unused_macros)]
#[path = "common/unread_world.rs"]
mod world;

use ciris_persist::ask::blobs::{may_serve, MayServe};
use ciris_persist::ask::disclosures::Fetched;
use ciris_persist::ask::moderation::{
    content_class_flag, members_action_tombstone, moderation_ballot, Flag, RoomAct,
};
use ciris_persist::ask::produce::{
    content_withdraw, file_row, found_room, further_voice, reconsideration, takedown_notice,
    ContentFacts, FileAddress, FileBody, Founder, Founding, GroupKind, Reconsideration, Retraction,
    RoomVoice, TakedownNotice,
};
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::ask::seats::group_id32;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::erasable::{self, DisclosureSet};
use ciris_persist::Engine;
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

/// This held statement cannot be read any more; `again`: it is as it was. The new
/// store takes it from whoever offers it again; on SQLite nobody can bring it back
/// but by hand, so the test does.
async fn unreadable(e: &Engine, statement: &[u8], again: bool) {
    let its_id = decode_statement(statement).expect("decodes").statement_id;
    match e.backend() {
        ciris_persist::BackendDispatch::Sqlite(b) => {
            let bytes = if again { statement } else { &[0][..] };
            let handle = b.conn_handle();
            let done = handle.lock().execute(
                "UPDATE ceg_statements SET bytes = ?2 WHERE statement_id = ?1",
                rusqlite::params![&its_id[..], bytes],
            );
            assert_eq!(done.expect("an update"), 1);
        }
        #[cfg(feature = "ceg-under-test")]
        ciris_persist::BackendDispatch::Ceg(b) if !again => {
            let done = b.for_tests().damage_statement(&its_id).await;
            done.expect("damaged");
        }
        #[cfg(feature = "ceg")]
        ciris_persist::BackendDispatch::Ceg(_) => {
            put(e, statement, "the statement again").await;
        }
    }
}

/// How the delete is refused.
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
    /// The name's words, as they came with the row.
    name: DisclosureSet,
    notice: RowId,
    home: tempfile::TempDir,
}

impl Scene {
    /// The file is there.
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
            name: DisclosureSet::default(),
            notice: id(&st),
            home,
        };
        s.posts().await;
        s
    }

    /// Its file is taken down, and the window of the notice has passed.
    async fn taken_down() -> Scene {
        let mut s = Scene::new().await;
        s.takes_down().await;
        day(31);
        s
    }

    /// A member has reported the file and nobody defends it: the members' word
    /// removes it, and the window of that has passed.
    async fn removed() -> Scene {
        let mut s = Scene::new().await;
        let flag = Flag {
            after: &[],
            item: &id(&s.file).0,
            author: &s.c.pen.iss,
            class: "reported",
        };
        let d = content_class_flag(&s.b.pen, &s.act(2_100), &flag);
        let st = sign(&s.b, &d.expect("a flag")).await;
        s.notice = put(&s.b.engine, &st, "a report").await;
        day(3);
        let (dir, now) = (
            s.b.engine.federation_directory(),
            ciris_persist::host::clock::now(),
        );
        let room = group_id32(&s.group).expect("a room");
        let me = &s.b.pen.iss;
        let done = members_action_tombstone(dir.as_ref(), &room, &s.notice, me, now).await;
        assert!(done.expect("undefended").tombstoned);
        day(34);
        s
    }

    fn act(&self, at: u64) -> RoomAct<'_> {
        RoomAct {
            kind: GroupKind::Community,
            group: &self.group,
            head: &self.head,
            voice: RoomVoice::Public,
            asserted_at_ms: at,
        }
    }

    /// The moderator says of the report whether the file is removed.
    async fn moderates(&self, keep: bool, at: u64) {
        let choice = if keep { "for" } else { "against" };
        let d = moderation_ballot(&self.a.pen, &self.act(at), &self.notice.0, choice);
        let st = sign(&self.a, &d.expect("a ballot")).await;
        put(&self.b.engine, &st, "a moderator's vote").await;
    }

    /// The author names the file again.
    async fn names_it_again(&self) {
        let (by, row) = (&self.c.pen.iss, id(&self.file));
        let put = self.b.engine.put_disclosures(by, &row, &self.name).await;
        put.expect("the door of the words");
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
        self.name = d.disclosures.clone();
    }

    /// The notice is held, and not carried out.
    async fn states_a_notice(&mut self, law: &str) -> Vec<u8> {
        let by = &self.a.pen;
        let d = takedown_notice(
            by,
            &TakedownNotice {
                legal_basis: law,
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
        st
    }

    async fn takes_down(&mut self) {
        // Thirty days.
        self.states_a_notice("community_standards").await;
        let done = self.b.engine.takedown_tombstone(&self.notice).await;
        assert!(done.expect("the notice counts").tombstoned);
    }

    /// The reviewer lifts the notice.
    async fn lifts(&self) -> Vec<u8> {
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
        st
    }

    async fn unreadable(&self, statement: &[u8], again: bool) {
        unreadable(&self.b.engine, statement, again).await;
    }

    /// The author withdraws the file; what erases it is the engine's own door.
    async fn withdraws(&self) -> Vec<u8> {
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
        let _ = self.b.engine.withdrawal_sweep().await;
        st
    }

    /// Refuse deletes from now on, or no more.
    fn refuses(&self, how: Refused, on: bool) {
        match self.b.engine.backend() {
            ciris_persist::BackendDispatch::Sqlite(b) => {
                let (at, handle) = (hex::encode(self.digest), b.conn_handle());
                let sql = match (how, on) {
                    (Refused::BytesStay, true) => format!(
                        "CREATE TRIGGER stay BEFORE DELETE ON federation_blobs \
                         WHEN lower(hex(OLD.sha256)) = '{at}' OR OLD.sha256 = '{at}' \
                         BEGIN SELECT RAISE(ABORT, 'the bytes stay'); END"
                    ),
                    (Refused::BytesStay, false) => "DROP TRIGGER stay".into(),
                    (Refused::Full, true) => "PRAGMA query_only = 1".into(),
                    (Refused::Full, false) => "PRAGMA query_only = 0".into(),
                };
                handle.lock().execute_batch(&sql).expect("a switch");
            }
            #[cfg(feature = "ceg-under-test")]
            ciris_persist::BackendDispatch::Ceg(b) => match how {
                Refused::BytesStay => b.for_tests().bytes_stay(on),
                Refused::Full => b.for_tests().disk_is_full(on),
            },
            #[cfg(all(feature = "ceg", not(feature = "ceg-under-test")))]
            ciris_persist::BackendDispatch::Ceg(_) => panic!("build with `ceg-under-test`"),
        }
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

    async fn has_bytes(&self) -> bool {
        let has = match self.b.engine.backend() {
            ciris_persist::BackendDispatch::Sqlite(b) => {
                ciris_persist::ask::blobs::has(b.as_ref(), &[self.digest]).await
            }
            #[cfg(feature = "ceg")]
            ciris_persist::BackendDispatch::Ceg(b) => {
                ciris_persist::ask::blobs::has(b.as_ref(), &[self.digest]).await
            }
        };
        has.expect("a read")[0]
    }

    /// What there is of the file, and who is given it.
    async fn stands(&self) -> String {
        let (e, to) = (&self.b.engine, &self.r.pen.iss);
        let dir = e.federation_directory();
        let row = id(&self.file);
        let serves = may_serve(dir.as_ref(), to, &row, &self.digest).await;
        let name = match e.fetch_disclosures(to, &row).await.expect("a read") {
            Fetched::Disclosed(s) if !s.disclosures.is_empty() => "given",
            _ => "not given",
        };
        let is = |yes: bool, a: &'static str, b: &'static str| if yes { a } else { b };
        format!(
            "{}, bytes {} and {}, name {name}",
            is(self.is_final().await, "final", "open"),
            is(self.has_bytes().await, "here", "gone"),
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

/// What was said, line by line. `(old, new)`: SQLite says the first, the new store
/// the second, by a decision on record.
fn is(at: &str, said: &[String], expected: &[(&str, &str)]) {
    assert_eq!(said.len(), expected.len(), "{at}: {said:#?}");
    for (said, (old, new)) in said.iter().zip(expected) {
        assert_eq!(said, if NEW { new } else { old }, "{at}");
    }
}

const fn both(line: &str) -> (&str, &str) {
    (line, line)
}

const HERE: &str = "bytes here and served, name given";
const AWAY: &str = "bytes here and not served, name not given";
const GONE: &str = "bytes gone and not served, name not given";
/// The delete of the name was done when that of the bytes was refused.
const NAMELESS: &str = "bytes here and served, name not given";

/// A takedown is lifted after its close was asked for and refused by the disk, and
/// once more before anybody asked. One sweep follows, then the host asks again, and
/// the author names the file again.
///
/// The same on both: after the lift nothing more is deleted. A file whose bytes
/// alone were refused has lost its name, for that goes first; the author can give
/// it again. On purpose apart: the new store remembers that the end was asked for,
/// and its sweep ends the purge; on SQLite the host asks again.
#[test]
fn a_takedown_is_lifted_while_its_close_is_open() {
    big(|| async {
        let mut left_open = 0;
        for how in [Refused::BytesStay, Refused::Full] {
            for before in [false, true] {
                let at = format!("{how:?}, lifted before the asking: {before}");
                let s = Scene::taken_down().await;
                if before {
                    s.lifts().await;
                }
                s.refuses(how, true);
                let mut said = vec![s.asks_for_the_end().await];
                s.refuses(how, false);
                left_open += u32::from(!s.is_final().await);
                if !before {
                    said.push(s.stands().await);
                    s.lifts().await;
                }
                said.push(s.stands().await);
                s.sweeps().await;
                said.push(s.stands().await);
                said.push(s.asks_for_the_end().await);
                s.names_it_again().await;
                said.push(s.stands().await);

                let (open, end) = (|x| format!("open, {x}"), |x| format!("final, {x}"));
                let left = match (how, before) {
                    (Refused::BytesStay, false) => NAMELESS,
                    _ => HERE,
                };
                let (o_away, o_left) = (open(AWAY), open(left));
                let (f_left, f_here) = (end(left), end(HERE));
                let (void, again) = (
                    "void, deleted nothing",
                    "not void, deleted nothing, final before",
                );
                let expected = match (how, before) {
                    // A lifted notice deletes nothing, so no delete is refused.
                    (Refused::BytesStay, true) => vec![
                        both(void),
                        both(&f_left),
                        both(&f_left),
                        both(again),
                        both(&f_here),
                    ],
                    // Not even the asking could be noted.
                    (Refused::Full, true) => vec![
                        both("refused"),
                        both(&o_left),
                        both(&o_left),
                        both(void),
                        both(&f_here),
                    ],
                    _ => vec![
                        both("refused"),
                        both(&o_away),
                        both(&o_left),
                        (&o_left, &f_left),
                        (void, again),
                        both(&f_here),
                    ],
                };
                is(&at, &said, &expected);
            }
        }
        assert_eq!(left_open, 3, "closes left open");
    });
}

/// A purge whose end nobody asked for: its window has passed, the author
/// withdraws the same file, and the disk refuses the delete of the withdrawal
/// once. The withdrawal takes the bytes; no sweep ends the purge, on neither
/// store. The host's word does.
#[test]
fn a_purge_whose_end_nobody_asked_for_stays_open() {
    big(|| async {
        let s = Scene::taken_down().await;
        s.refuses(Refused::BytesStay, true);
        s.withdraws().await;
        let mut said = vec![s.stands().await];
        // SQLite says that it has them still; the new store says no, and they lie
        // in its file.
        let refused = if NEW {
            s.on_disk() == Some(true)
        } else {
            said[0].contains("here")
        };
        assert!(refused, "the delete was refused");
        s.refuses(Refused::BytesStay, false);
        for _ in 0..2 {
            s.sweeps().await;
            let swept = s.b.engine.withdrawal_sweep().await;
            swept.expect("a sweep of withdrawals");
            said.push(s.stands().await);
            assert_ne!(s.on_disk(), Some(true), "the bytes are deleted by now");
        }
        said.push(s.asks_for_the_end().await);
        said.push(s.stands().await);
        let (away, gone) = (format!("open, {AWAY}"), format!("open, {GONE}"));
        let end = format!("final, {GONE}");
        let expected = [
            (&away[..], &gone[..]),
            both(&gone),
            both(&gone),
            both("not void, deleted nothing"),
            both(&end),
        ];
        is("nobody asked", &said, &expected);
    });
}

/// The members removed a file, the moderator keeps it, and then removes it again.
/// Before that the host may have asked for the end and been let, with the delete
/// refused by the disk; and it may ask while the file is kept, and is refused.
///
/// SQLite keeps no word of an asking: no sweep ends the purge there, whatever was
/// asked. The new store ends it by a sweep where the host was let and did not ask
/// again; its newest question counts.
#[test]
fn the_newest_question_for_an_end_counts() {
    big(|| async {
        for (let_before, asks_again) in [(false, false), (true, false), (false, true), (true, true)]
        {
            let s = Scene::removed().await;
            let mut said = vec![s.stands().await];
            if let_before {
                s.refuses(Refused::BytesStay, true);
                assert_eq!(s.asks_for_the_end().await, "refused");
                s.refuses(Refused::BytesStay, false);
            }
            s.moderates(true, 2_200).await;
            s.sweeps().await;
            said.push(s.stands().await);
            if asks_again {
                assert_eq!(s.asks_for_the_end().await, "void, deleted nothing");
            }
            s.moderates(false, 2_203).await;
            said.push(s.stands().await);
            s.sweeps().await;
            s.sweeps().await;
            said.push(s.stands().await);
            said.push(s.asks_for_the_end().await);
            said.push(s.stands().await);

            let away = format!("open, {AWAY}");
            let kept = format!("open, {}", if let_before { NAMELESS } else { HERE });
            let end = format!("final, {GONE}");
            let by_a_sweep = let_before && !asks_again;
            let after = if by_a_sweep { &end } else { &away };
            let asked = if by_a_sweep {
                "not void, deleted nothing, final before"
            } else {
                "not void, deleted"
            };
            let expected = [
                both(&away),
                both(&kept),
                both(&away),
                (&away[..], &after[..]),
                ("not void, deleted", asked),
                both(&end),
            ];
            let at = format!("let before: {let_before}, asks again: {asks_again}");
            is(&at, &said, &expected);
        }
    });
}

/// Four doors that delete meet a held statement that cannot be read any more: the
/// ruling that lifted a takedown, the notice itself, the row of the file, and the
/// withdrawal. Both stores refuse, delete nothing, and go on when the statement can
/// be read again. SQLite says it as an error of the read, the new store as a refusal
/// to be tried again.
#[test]
fn a_door_that_deletes_meets_a_statement_that_cannot_be_read() {
    /// Of a refusal: is it that of this store?
    fn refused<T: std::fmt::Debug, E: std::fmt::Debug>(at: &str, r: Result<T, E>) {
        let said = format!("{r:?}");
        let its_words = if NEW {
            "retryable\": Bool(true)"
        } else {
            "does not decode"
        };
        assert!(
            said.starts_with("Err(") && said.contains(its_words),
            "{at}: {said}"
        );
    }
    big(|| async {
        // The end of a takedown, with the ruling that lifted it.
        let s = Scene::taken_down().await;
        let ruling = s.lifts().await;
        s.unreadable(&ruling, false).await;
        let e = &s.b.engine;
        refused("the ruling", e.purge_finalize(&s.notice.hex()).await);
        let sweep = e.takedown_sweep().await.expect("a sweep");
        assert!(sweep.executed.is_empty());
        assert!(!s.is_final().await && s.has_bytes().await);
        s.unreadable(&ruling, true).await;
        assert_eq!(s.asks_for_the_end().await, "void, deleted nothing");
        assert_eq!(s.stands().await, format!("final, {HERE}"));

        // Before it is carried out: a law that destroys at once.
        for what in ["the notice", "the file's row"] {
            let mut s = Scene::new().await;
            let notice = s.states_a_notice("ncmec_csam").await;
            let hurt = if what == "the notice" {
                notice
            } else {
                s.file.clone()
            };
            s.unreadable(&hurt, false).await;
            let e = &s.b.engine;
            refused(what, e.takedown_tombstone(&s.notice).await);
            let sweep = e.takedown_sweep().await.expect("a sweep");
            assert_eq!(
                (sweep.executed.len(), sweep.skipped.len()),
                (0, 1),
                "{what}"
            );
            assert!(s.has_bytes().await, "{what}");
            s.unreadable(&hurt, true).await;
            let sweep = e.takedown_sweep().await.expect("a sweep");
            assert_eq!(
                (sweep.executed.len(), sweep.skipped.len()),
                (1, 0),
                "{what}"
            );
            assert!(!s.has_bytes().await && s.on_disk() != Some(true), "{what}");
        }

        // The withdrawal, whose delete the disk had refused.
        let s = Scene::new().await;
        s.refuses(Refused::BytesStay, true);
        let w = s.withdraws().await;
        s.refuses(Refused::BytesStay, false);
        s.unreadable(&w, false).await;
        let swept = s.b.engine.withdrawal_sweep().await.expect("a sweep");
        assert_eq!((swept.failed, swept.settled), (1, 0));
        let there = if NEW {
            s.on_disk() == Some(true)
        } else {
            s.has_bytes().await
        };
        assert!(there, "the bytes are not deleted");
        s.unreadable(&w, true).await;
        let swept = s.b.engine.withdrawal_sweep().await.expect("a sweep");
        assert_eq!((swept.failed, swept.settled), (0, 1));
        assert!(!s.has_bytes().await && s.on_disk() != Some(true));
    });
}

/// A row that waits for its count has waited too long, and one of its voices cannot be read.
#[test]
fn a_lapse_meets_a_voice_that_cannot_be_read() {
    use ciris_persist::federation::edition2::fold::{lapse_short_counted_rows, reason, FoldRecord};
    big(|| async {
        let s = Scene::new().await;
        let e = &s.b.engine;
        let founders: Vec<Founder> = [&s.a, &s.r, &s.c, &s.b]
            .iter()
            .map(|p| Founder {
                key: p.pen.iss.clone(),
                role: None,
            })
            .collect();
        let f = found_room(
            &s.a.pen,
            &Founding {
                kind: GroupKind::Community,
                name: "short",
                founders: &founders,
                duty_holders: &[],
                consensus_protocol: "majority",
                founded_at_ms: 1000,
                nonce: &world::fresh(),
                membership: None,
                cites: &[],
                voice: None,
            },
        );
        let first = sign(&s.a, &f.expect("a room").draft).await;
        put(e, &first, "a founding").await;
        let second = sign(&s.r, &further_voice(&first, &s.r.pen).expect("voice")).await;
        put(e, &second, "a second founder").await;
        let dir = e.federation_directory();
        // It waits for its count, as the door writes that.
        let waits = FoldRecord {
            row_id: id(&first),
            family: decode_statement(&first)
                .expect("decodes")
                .family
                .unwrap_or_default(),
            tier: "local".into(),
            replicated: false,
            plane: "p".into(),
            slot: "s".into(),
            held: Some((reason::COUNT_SHORT.into(), "two of three".into())),
            reads: [id(&first).hex()].into(),
        };
        dir.put_fold_record(&waits).await.expect("a fold record");
        let lapse = async || {
            let done = lapse_short_counted_rows(dir.as_ref(), ciris_persist::host::clock::now());
            let held = dir.edition2_voices(&id(&first)).await;
            format!(
                "{:?}; before it {:?} voices",
                done.await,
                held.map(|v| v.len())
            )
        };
        println!("LAPSE early {}", lapse().await);
        unreadable(e, &second, false).await;
        day(40);
        println!("LAPSE damaged {}", lapse().await);
        println!("LAPSE damaged again {}", lapse().await);
        if dir
            .edition2_first_held_us(&id(&first))
            .await
            .expect("a read")
            .is_some()
        {
            unreadable(e, &second, true).await;
        }
        println!("LAPSE whole {}", lapse().await);
        println!("LAPSE after {}", lapse().await);
    });
}

/// A steward's purge and a statement it rests on that cannot be read.
#[cfg(feature = "test-anchor")]
#[test]
fn a_stewards_purge_meets_a_statement_that_cannot_be_read() {
    use ciris_persist::ask::produce::{
        steward_purge_notice, steward_purge_ruling, Pen, PurgePlacement, StewardPurgeNotice,
        StewardPurgeRuling,
    };
    use ciris_persist::ask::steward::{blob_record, row_record};
    use ciris_persist::ask::takedown::origin::LOCAL;
    use ciris_persist::federation::edition2::emit::Draft;
    use ciris_persist::federation::edition2::fixture_genesis as genesis;
    big(|| async {
        std::env::set_var("CIRIS_TESTING_MODE", "true");
        ciris_persist::federation::edition2::genesis::add_test_attestation_root(
            genesis::mock_attestation_root_der(),
        );
        let pen = |n: u8| Pen {
            kid: genesis::kid_of(n),
            iss: genesis::identity_ref_of(n),
        };
        let signed = |n: u8, d: &Draft| {
            let voice = genesis::test_key(n).sign(&d.sig_structure);
            d.assemble(voice.expect("a fixture key signs"))
        };
        for what in ["the notice", "its second voice", "the ruling"] {
            let s = Scene::new().await;
            let e = &s.b.engine;
            genesis::install_v2_engine(e).await.expect("the genesis");
            let dir = e.federation_directory();
            let root = ciris_persist::ask::root::in_force(dir.as_ref(), None, None).await;
            let root = root.expect("a genesis in force");
            let bundle = root.bundle.expect("a bundle").0;
            let selection = vec![row_record(&id(&s.file)), blob_record(&s.digest)];
            let at = genesis::bundle_v2().asserted_at_ms;
            let d = steward_purge_notice(
                &pen(1),
                &StewardPurgeNotice {
                    lineage: &root.family_key_id.expect("a name"),
                    bundle: &bundle,
                    selection: &selection,
                    selection_counts: None,
                    content_holders: &[],
                    jurisdiction: "US",
                    good_faith_statement: "made by a test",
                    claim_text: "made by a test",
                    expires_at_ms: None,
                    placement: PurgePlacement::Commons,
                    asserted_at_ms: at + 4_000,
                },
            );
            let first = signed(1, &d.expect("a notice"));
            put(e, &first, "a notice").await;
            let second = signed(2, &further_voice(&first, &pen(2)).expect("voice"));
            put(e, &second, "a second holder").await;
            let notice = id(&first);
            let mut hurt = if what == "the notice" { first } else { second };
            let said = |at: &str, t: String| println!("STEWARD {what}, {at}: {t}");
            if what != "the ruling" {
                unreadable(e, &hurt, false).await;
                let done = e.steward_purge_execute(&notice, &selection, LOCAL).await;
                said("carry out", format!("{done:?}"));
                unreadable(e, &hurt, true).await;
            }
            let done = e.steward_purge_execute(&notice, &selection, LOCAL).await;
            said("carry out whole", format!("{done:?}"));
            if what == "the ruling" {
                let d = steward_purge_ruling(
                    &pen(1),
                    &StewardPurgeRuling {
                        grounds: "procedural_error",
                        outcome: "reversed",
                        bundle: &bundle,
                        notice: &notice.0,
                        placement: PurgePlacement::Commons,
                        asserted_at_ms: at + 5_000,
                    },
                );
                hurt = signed(1, &d.expect("a ruling"));
                put(e, &hurt, "a ruling").await;
            }
            unreadable(e, &hurt, false).await;
            day(4);
            let end = async || {
                let done = e.purge_finalize(&notice.hex()).await;
                format!("{done:?}; bytes there: {}", s.has_bytes().await)
            };
            said("end", end().await);
            let sweep = e.takedown_sweep().await;
            said(
                "sweep",
                format!("{sweep:?}; bytes there: {}", s.has_bytes().await),
            );
            unreadable(e, &hurt, true).await;
            said("end whole", end().await);
            day(0);
        }
    });
}

/// One agent's traces are erased, and the statement of one of them cannot be read.
#[cfg(all(feature = "scrub", feature = "test-anchor"))]
#[test]
fn an_erasure_of_traces_meets_a_statement_that_cannot_be_read() {
    use ciris_persist::federation::BlobStorage as _;
    big(|| async {
        for hurt in 0..4 {
            let home = tempfile::tempdir().expect("a folder");
            let address = format!("sqlite:///{}", home.path().join("node.db").display());
            let signer = traces::signer();
            let e = traces::engine(&signer, &address).await;
            let of = ["agent-a", "agent-b", "agent-a", "agent-a"];
            let some: Vec<_> = (0i64..)
                .zip(of)
                .map(|(i, agent)| (format!("t-{i}"), agent, 1_500_000 + i))
                .collect();
            let (batch, rows) = traces::batch(&signer, &some).await;
            let taken =
                e.receive_and_persist(batch.as_bytes(), &ciris_persist::scrub::NullScrubber);
            taken.await.expect("taken");
            let there = async || {
                let mut all = Vec::new();
                for t in &rows {
                    let has = match e.backend() {
                        ciris_persist::BackendDispatch::Sqlite(b) => b.has_blob(&t.body).await,
                        #[cfg(feature = "ceg")]
                        ciris_persist::BackendDispatch::Ceg(b) => b.has_blob(&t.body).await,
                    };
                    all.push(has.expect("a read"));
                }
                all
            };
            println!("TRACES before {:?}", there().await);
            unreadable(&e, &rows[hurt].statement, false).await;
            for at in ["damaged", "again"] {
                let done = e.delete_traces_for_agent_id_hash("agent-a").await;
                println!(
                    "TRACES {hurt} {at} {:.60} {:?}",
                    format!("{done:?}"),
                    there().await
                );
            }
            unreadable(&e, &rows[hurt].statement, true).await;
            let done = e.delete_traces_for_agent_id_hash("agent-a").await;
            println!(
                "TRACES {hurt} whole {:.40} {:?}",
                format!("{done:?}"),
                there().await
            );
        }
    });
}
