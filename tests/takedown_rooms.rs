//! v63.9.0 (CIRISPersist#1393; CC 4.5.3, CC 4.5.5, CC 4.5.13) — **what a takedown
//! takes, and what it leaves.**
//!
//! A notice takes down a row of its own room: a message's words as well as a file,
//! and a file's name with its bytes. It counts for every row of that room that
//! commits to the bytes it names, and for no row of another room: anybody may post
//! the same file in a room of their own, and take it down there.
//!
//! Two rooms on one node (`b`'s, who is in both). In the first, `a` holds
//! `takedown` and `slash`, `r` holds `review`, and `c` writes. The second is `m`'s
//! own, and `m` holds every duty in it. SQLite, on a file that is searched for what
//! was destroyed; Postgres where `CIRIS_PERSIST_TEST_PG_URL` is set.
//!
//! v63.10.0: nobody stops a takedown, a quarantine or a page with a row that names a
//! row nobody has.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;
#[path = "common/lose_a_purge.rs"]
mod lose_a_purge;
#[path = "common/on_disk.rs"]
mod on_disk;
#[allow(unused_macros)]
#[path = "common/unread_world.rs"]
mod world;

use ciris_persist::ask::blobs::{may_offer_blob, may_serve, BlobPlaneError, MayServe};
use ciris_persist::ask::chunks::{plan_file, ChunkError, ManifestOutcome, PlannedFile};
use ciris_persist::ask::disclosures::Fetched;
use ciris_persist::ask::moderation::{
    content_class_flag, items_view, members_action_tombstone, moderation_ballot, new_report_names,
    objection_raised, open_reports, quarantine_withhold, report_state, window_held, Flag, PageItem,
    RoomAct, WindowAt,
};
use ciris_persist::ask::produce::{
    content_row, content_withdraw, counted_removal, file_row, found_room, further_voice,
    reconsideration, takedown_notice, Change, ContentFacts, FileAddress, FileBody, Founder,
    Founding, GroupKind, Reconsideration, Retraction, RoomVoice, TakedownNotice, VoiceEntries,
};
use ciris_persist::ask::quarantine::withheld;
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::ask::seats::{group_id32, rows_left_out};
use ciris_persist::ask::takedown::{taken_down, TakedownReport};
use ciris_persist::federation::edition2::emit::{
    draft_row, family_of_dimension, family_of_statement, sorted_map, Draft,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::erasable::{self, BlindDraft};
use ciris_persist::federation::Error;
use ciris_persist::present::k5::copy::{LinkFacts, Want};
use ciris_persist::present::k5::moderation::ReportState;
use ciris_persist::present::k5::planes::LinkShaping;
use ciris_persist::present::k5::quarantine::Withheld;
use ciris_verify_core::cde::{self, Value};
use sha2::Digest as _;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use world::{person, put, sign, Person};

/// The windowed basis (30 days), and one that destroys on receipt.
const WINDOWED: &str = "community_standards";
const AT_ONCE: &str = "ncmec_csam";

// ------------------------------------------------------------------ clock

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
    static C: OnceLock<Arc<Days>> = OnceLock::new();
    let c = C.get_or_init(|| {
        let c = Arc::new(Days(AtomicI64::new(0)));
        ciris_persist::host::clock::install(c.clone());
        c
    });
    c.0.store(n, Ordering::SeqCst);
}

/// One scene at a time where a process runs several: they share the clock.
static ONE: Mutex<()> = Mutex::new(());

// ------------------------------------------------------------------ scene

fn t(x: &str) -> Value {
    Value::Text(x.to_owned())
}

fn sha(b: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(b).into()
}

fn id(st: &[u8]) -> RowId {
    RowId::of_statement(st).expect("row id")
}

fn token(e: &Error) -> &str {
    match e {
        Error::PurgeRefused { token, .. } => token,
        other => panic!("not a refusal by a tombstone: {other:?}"),
    }
}

struct Room {
    group: String,
    head: [u8; 32],
}

impl Room {
    fn facts(&self, at: u64) -> ContentFacts<'_> {
        ContentFacts {
            kind: GroupKind::Community,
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

/// A file held on `b`'s node: its row, its digest and its name's.
struct Posted {
    st: Vec<u8>,
    digest: [u8; 32],
    name_digest: [u8; 32],
}

struct Scene {
    a: Person,
    r: Person,
    c: Person,
    m: Person,
    b: Person,
    first: Room,
    second: Room,
    /// The directory of `b`'s store, on SQLite.
    home: Option<tempfile::TempDir>,
}

async fn founded(store: &Person, members: &[&Person], duties: &[(&str, &[&str])]) -> Room {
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
            kind: GroupKind::Community,
            name: "takedowns",
            founders: &founders,
            duty_holders: duties,
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &world::fresh(),
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let st = sign(one, &f.draft).await;
    put(&store.engine, &st, "a founding").await;
    for p in &members[1..] {
        let voice = sign(p, &further_voice(&st, &p.pen).expect("voice")).await;
        put(&store.engine, &voice, "another founder").await;
    }
    Room {
        group: f.group.clone(),
        head: id(&st).0,
    }
}

impl Scene {
    async fn new(dsn: &str) -> Self {
        day(0);
        // `b`'s node is a file, so that the disk can be searched.
        let home = dsn
            .starts_with("sqlite")
            .then(|| tempfile::tempdir().expect("a directory"));
        let node = home.as_ref().map_or_else(
            || dsn.to_owned(),
            |h| format!("sqlite:///{}", h.path().join("node.db").display()),
        );
        let (a, r, c, m, b) = (
            person(dsn).await,
            person(dsn).await,
            person(dsn).await,
            person(dsn).await,
            person(&node).await,
        );
        // As a host does: without its device keys a node cuts no withdrawn row.
        b.engine
            .set_local_device_keys(Default::default())
            .await
            .expect("device keys");
        for p in [&a, &r, &c, &m, &b] {
            put(&b.engine, &p.record, "a key record").await;
        }
        let (of_a, of_r) = ([a.pen.iss.as_str()], [r.pen.iss.as_str()]);
        let of_m = [m.pen.iss.as_str()];
        let first = founded(
            &b,
            &[&a, &r, &c, &b],
            &[
                ("moderate", &of_a),
                ("takedown", &of_a),
                ("slash", &of_a),
                ("review", &of_r),
            ],
        )
        .await;
        let second = founded(
            &b,
            &[&m, &b],
            &[("moderate", &of_m), ("takedown", &of_m), ("review", &of_m)],
        )
        .await;
        Self {
            a,
            r,
            c,
            m,
            b,
            first,
            second,
            home,
        }
    }

    /// Whether `mark` stands anywhere in `b`'s store on the disk; `None` on
    /// Postgres.
    fn on_disk(&self, mark: &str) -> Option<bool> {
        let home = self.home.as_ref()?;
        let found = on_disk::found_on_disk(home.path(), &[mark.as_bytes().to_vec()]);
        Some(!found.is_empty())
    }

    /// `by`'s message in `r`, held with its words: its bare statement and the
    /// draft its words came with.
    async fn says(&self, by: &Person, r: &Room, words: &str, at: u64) -> (Vec<u8>, BlindDraft) {
        let d = content_row(
            &by.pen,
            "chat:message:v1",
            &Value::Map(vec![(t("text"), t(words))]),
            &r.facts(at),
        )
        .expect("message");
        let bare = sign(by, &d.draft).await;
        self.hold(&bare, &d).await;
        (bare, d)
    }

    /// Hold `bare` with the words `d` minted for it, as a peer presents them.
    async fn hold(&self, bare: &[u8], d: &BlindDraft) {
        let st = erasable::with_disclosures(bare, &d.disclosures.disclosures).expect("presented");
        put(&self.b.engine, &st, "a row with its words").await;
    }

    /// `by`'s file in `r`, held with its name; its bytes put where given.
    async fn posts(&self, by: &Person, r: &Room, name: &str, bytes: &[u8], at: u64) -> Posted {
        let digest = sha(bytes);
        let public = FileBody::Public {
            format: "text/plain",
            name,
            codec: None,
        };
        let d = file_row(
            &by.pen,
            FileAddress::Digest(&format!("sha256:{}", hex::encode(digest))),
            bytes.len() as u64,
            None,
            &public,
            &r.facts(at),
        )
        .expect("file row");
        let st = sign(by, &d.draft).await;
        self.hold(&st, &d).await;
        self.b
            .engine
            .put_file_bytes(&id(&st), bytes)
            .await
            .expect("the bytes are kept");
        Posted {
            st,
            digest,
            name_digest: d.disclosures.digests()[0],
        }
    }

    /// `by`'s notice in `r` on the row `st`, naming `digest`: held, not executed.
    async fn notice(
        &self,
        by: &Person,
        r: &Room,
        st: &[u8],
        digest: &[u8; 32],
        basis: &str,
        at: u64,
    ) -> RowId {
        let holders = [by.pen.iss.as_str()];
        let d = takedown_notice(
            &by.pen,
            &TakedownNotice {
                legal_basis: basis,
                kind: GroupKind::Community,
                group: &r.group,
                head: &r.head,
                content_row: &id(st).0,
                content_sha256: digest,
                content_holders: &holders,
                claimant: &by.pen.iss,
                jurisdiction: "US",
                good_faith_statement: "in good faith",
                claim_text: "breaks the room's standards",
                counter_notice_channel: None,
                expires_at_ms: None,
                voice: RoomVoice::Public,
                asserted_at_ms: at,
            },
        )
        .expect("notice");
        put(&self.b.engine, &sign(by, &d).await, "a notice").await
    }

    /// The same, carried out on `b`'s node.
    async fn takes_down(
        &self,
        by: &Person,
        r: &Room,
        st: &[u8],
        digest: &[u8; 32],
        basis: &str,
        at: u64,
    ) -> (RowId, TakedownReport) {
        let n = self.notice(by, r, st, digest, basis, at).await;
        let rep = self.b.engine.takedown_tombstone(&n).await;
        (n, rep.expect("the notice counts"))
    }

    /// `by`'s ruling in `r` that reverses the notice `n`.
    async fn reverses(&self, by: &Person, r: &Room, n: &RowId, at: u64) -> RowId {
        let d = reconsideration(
            &by.pen,
            &Reconsideration {
                grounds: "procedural_error",
                outcome: Some("reversed"),
                kind: GroupKind::Community,
                group: &r.group,
                head: Some(&r.head),
                notice: &n.0,
                voice: RoomVoice::Public,
                asserted_at_ms: at,
            },
        )
        .expect("ruling");
        put(&self.b.engine, &sign(by, &d).await, "a reversal").await
    }

    /// Carry out the held notice `n`.
    async fn takes_down_held(&self, n: &RowId) -> TakedownReport {
        let done = self.b.engine.takedown_tombstone(n).await;
        done.expect("carried out")
    }

    /// An act in the first room, now.
    fn act(&self) -> RoomAct<'_> {
        RoomAct {
            kind: GroupKind::Community,
            group: &self.first.group,
            head: &self.first.head,
            voice: RoomVoice::Public,
            asserted_at_ms: now(),
        }
    }

    /// `by`'s row `d`, held; with `gap` it also cites a row nobody has.
    async fn signs(&self, by: &Person, d: &Draft, gap: bool) -> RowId {
        let mut st = sign(by, d).await;
        if gap {
            let (family, row_type) = family_of_statement(&st).expect("a family");
            let sub = decode_statement(&st).expect("a statement").sub;
            let d = world::redraft(&by.pen, d, &sub, &row_type, &family, |m| {
                world::with_also_cites(m, &[GONE]);
            });
            st = sign(by, &d).await;
        }
        put(&self.b.engine, &st, "a row").await
    }

    /// `by` objects to the act `on`.
    async fn objects(&self, by: &Person, on: &RowId, gap: bool) -> RowId {
        let d = objection_raised(&by.pen, &self.act(), &on.0, None).expect("an objection");
        self.signs(by, &d, gap).await
    }

    /// `voices` put `who` out of the first room.
    async fn puts_out(&self, who: &Person, voices: &[&Person]) -> RowId {
        let at = now();
        let change = Change {
            kind: GroupKind::Community,
            group: &self.first.group,
            member: &who.pen.iss,
            head: &self.first.head,
            further_heads: &[],
            effective_at_ms: at,
            asserted_at_ms: at,
            voice: RoomVoice::Public,
            voice_entries: VoiceEntries::NoneCited,
        };
        let d = counted_removal(&voices[0].pen, &change, at, &[], None).expect("a removal");
        let st = sign(voices[0], &d).await;
        for v in &voices[1..] {
            let voice = sign(v, &further_voice(&st, &v.pen).expect("a voice")).await;
            put(&self.b.engine, &voice, "a voice").await;
        }
        put(&self.b.engine, &st, "a removal").await
    }

    /// What `r` is shown of the item, and what became of `report`.
    async fn shown(&self, item: &RowId, report: &RowId) -> (PageItem, ReportState) {
        let dir = self.b.engine.federation_directory();
        let gid = group_id32(&self.first.group).expect("room");
        let at = i64::try_from(now()).expect("ms");
        let page = items_view(dir.as_ref(), &gid, &[*item], &self.r.pen.iss, at).await;
        let state = report_state(dir.as_ref(), &gid, report, None, at).await;
        (page.expect("the page").remove(0).1, state.expect("read"))
    }

    async fn finalizes(&self, n: &RowId) -> ciris_persist::ask::takedown::TakedownFinalized {
        let done = self.b.engine.purge_finalize(&hex::encode(n.0)).await;
        done.expect("finalized")
    }

    /// Whether `b`'s node gives `to` the words `words` with the row `st`, by both
    /// ways a peer gets them; its own host reads them exactly then.
    async fn gives(&self, to: &Person, st: &[u8], words: &str) -> bool {
        let w = words.as_bytes();
        let has = |s: &[u8]| s.windows(w.len()).any(|x| x == w);
        let e = &self.b.engine;
        let given = match e.fetch_disclosures(&to.pen.iss, &id(st)).await {
            Ok(Fetched::Disclosed(s)) => s.disclosures.iter().any(|d| has(d)),
            other => panic!("a member asks: {other:?}"),
        };
        let beside = e.statement_for_peer(&to.pen.iss, &id(st)).await;
        let beside = beside.expect("read").expect("the statement is served");
        assert_eq!(given, has(&beside), "one answer by both ways");
        let own = e.row_payload_opened(&id(st)).await;
        let own = cde::encode(&own.expect("read").expect("the row is held"));
        assert_eq!(given, has(&own), "and the node's own host reads the same");
        given
    }

    /// Whether `b`'s node serves `to` the file `f` under the row `st`: the two gates
    /// a host asks agree.
    async fn serves(&self, to: &Person, st: &[u8], digest: &[u8; 32]) -> bool {
        let dir = self.b.engine.federation_directory();
        let serve = may_serve(dir.as_ref(), &to.pen.iss, &id(st), digest)
            .await
            .expect("may_serve");
        serve == MayServe::Yes
    }

    /// What the Kernel's gate says of offering `to` the blob `digest` from `b`'s node,
    /// which holds the bytes and has signed no receipt for them.
    async fn offer(&self, to: &Person, digest: &[u8; 32], size: u64) -> &'static str {
        let link = LinkFacts {
            attributed: Some(to.pen.iss.clone()),
            key_matches_row: true,
            announced: false,
            shaping: LinkShaping::None,
            wants: Want::Bytes,
            whole_size: size,
        };
        let dir = self.b.engine.federation_directory();
        let me = &self.b.pen.iss;
        let v = may_offer_blob(dir.as_ref(), me, &to.pen.iss, digest, &link, true).await;
        v.expect("may_offer").word()
    }

    /// Whether the bytes at `digest` are in `b`'s store.
    async fn holds(&self, digest: &[u8; 32]) -> bool {
        let e = &self.b.engine;
        if let Some(b) = e.sqlite_backend() {
            let has = ciris_persist::ask::blobs::has(b.as_ref(), &[*digest]).await;
            return has.expect("read")[0];
        }
        #[cfg(feature = "ceg")]
        if let ciris_persist::BackendDispatch::Ceg(b) = e.backend() {
            let has = ciris_persist::ask::blobs::has(b.as_ref(), &[*digest]).await;
            return has.expect("read")[0];
        }
        #[cfg(feature = "postgres")]
        if let Some(b) = e.postgres_backend() {
            let has = ciris_persist::ask::blobs::has(b.as_ref(), &[*digest]).await;
            return has.expect("read")[0];
        }
        panic!("no backend")
    }

    async fn takes_back(&self, by: &Person, r: &Room, st: &[u8], at: u64) -> RowId {
        let w = content_withdraw(
            &by.pen,
            &Retraction {
                target_statement: st,
                head: &r.head,
                voice: RoomVoice::Public,
                asserted_at_ms: at,
            },
        )
        .expect("withdrawal");
        let w = sign(by, &w).await;
        put(&self.b.engine, &w, "a withdrawal").await;
        self.b.engine.withdrawal_sweep().await.expect("sweep");
        id(&w)
    }
}

/// A row nobody has.
const GONE: [u8; 32] = [0x77; 32];

/// Now, by the scene's clock.
fn now() -> u64 {
    u64::try_from(ciris_persist::host::clock::now().timestamp_millis()).expect("after 1970")
}

fn file_of(tag: &str) -> Vec<u8> {
    tag.bytes().cycle().take(20_000).collect()
}

// ---------------------------------------------------------------- the cases

/// A notice on a message takes its words: from the moment the node holds the
/// notice, for its members and its own host. Inside the window they are kept, and a
/// reversal gives them back; after it they are gone, from the disk too.
async fn a_message(dsn: &str) {
    let s = Scene::new(dsn).await;
    let e = &s.b.engine;
    let w = "WORDS THAT BREAK THE RULES";
    let (st, d) = s.says(&s.c, &s.first, w, 2000).await;
    let (other, od) = s.says(&s.c, &s.first, "WORDS THAT DO NOT", 2001).await;
    assert!(s.gives(&s.r, &st, w).await, "a member is given the words");

    // Somebody who holds no `takedown` there takes nothing down.
    let bad = s
        .notice(
            &s.r,
            &s.first,
            &other,
            &od.disclosures.digests()[0],
            WINDOWED,
            2100,
        )
        .await;
    let refused = e.takedown_tombstone(&bad).await.expect_err("no duty");
    assert_eq!(token(&refused), "takedown_unauthorised");
    assert!(s.gives(&s.r, &other, "WORDS THAT DO NOT").await);

    let digest = d.disclosures.digests()[0];
    let n = s.notice(&s.a, &s.first, &st, &digest, WINDOWED, 2200).await;
    assert!(
        !s.gives(&s.r, &st, w).await,
        "withheld from the moment the notice is held"
    );
    let rep = e.takedown_tombstone(&n).await.expect("the notice counts");
    assert!(rep.tombstoned && !rep.bytes_destroyed, "{rep:?}");
    assert_eq!(rep.content_row, Some(hex::encode(id(&st).0)));
    assert!(!s.gives(&s.r, &st, w).await, "and once it is carried out");
    let dir = e.federation_directory();
    assert_eq!(taken_down(dir.as_ref(), &id(&st)).await.unwrap(), [n]);
    assert!(s.gives(&s.r, &other, "WORDS THAT DO NOT").await, "no other");
    s.hold(&st, &d).await;
    assert!(!s.gives(&s.r, &st, w).await, "nor when they come once more");

    // Reversed inside the window: they were kept, and are given again.
    let early = e.purge_finalize(&hex::encode(n.0)).await;
    assert_eq!(token(&early.expect_err("too early")), "purge_not_settled");
    assert_ne!(s.on_disk(w), Some(false), "kept for the window");
    s.reverses(&s.r, &s.first, &n, 2300).await;
    assert!(s.gives(&s.r, &st, w).await, "a reversal brings them back");
    day(31);
    assert!(s.finalizes(&n).await.voided, "and nothing is destroyed");
    assert!(s.gives(&s.r, &st, w).await);

    // Not reversed: gone after the window.
    day(0);
    let gone = "WORDS THAT GO FOR GOOD";
    let (st, d) = s.says(&s.c, &s.first, gone, 2400).await;
    let digest = d.disclosures.digests()[0];
    let (n, _) = s
        .takes_down(&s.a, &s.first, &st, &digest, WINDOWED, 2500)
        .await;
    assert_ne!(
        s.on_disk(gone),
        Some(false),
        "the search finds what is there"
    );
    day(31);
    let done = s.finalizes(&n).await;
    assert_eq!(
        (done.disclosures_cut, done.blobs_evicted),
        (1, 0),
        "{done:?}"
    );
    assert!(done.destroyed() && done.kept_for.is_empty());
    assert_ne!(s.on_disk(gone), Some(true), "gone from the disk");
    s.hold(&st, &d).await;
    assert!(!s.gives(&s.r, &st, gone).await, "and not taken in again");
    assert_ne!(s.on_disk(gone), Some(true));
    // A reversal restores the row's standing and never the bytes; its author may
    // send them again.
    s.reverses(&s.r, &s.first, &n, 2600).await;
    assert!(!s.gives(&s.r, &st, gone).await);
    s.hold(&st, &d).await;
    assert!(s.gives(&s.r, &st, gone).await);
    day(0);
}

/// Under a basis that destroys on receipt a file goes at once, and its name with it.
async fn a_files_name(dsn: &str) {
    let s = Scene::new(dsn).await;
    let bytes = file_of("BYTES THAT MUST GO ");
    let name = "A NAME THAT MUST GO";
    let f = s.posts(&s.c, &s.first, name, &bytes, 2000).await;
    assert!(s.gives(&s.r, &f.st, name).await && s.serves(&s.r, &f.st, &f.digest).await);
    assert_ne!(
        s.on_disk(name),
        Some(false),
        "the search finds what is there"
    );
    let (n, rep) = s
        .takes_down(&s.a, &s.first, &f.st, &f.digest, AT_ONCE, 2100)
        .await;
    assert!(rep.bytes_destroyed && rep.kept_for.is_empty(), "{rep:?}");
    assert!(!s.holds(&f.digest).await && !s.holds(&f.name_digest).await);
    assert_ne!(
        s.on_disk(name),
        Some(true),
        "the name is gone from the disk"
    );
    assert_ne!(
        s.on_disk("BYTES THAT MUST GO"),
        Some(true),
        "as the bytes are"
    );
    assert!(!s.gives(&s.r, &f.st, name).await && !s.serves(&s.r, &f.st, &f.digest).await);
    assert!(s.finalizes(&n).await.already_finalized);
    let again = s.b.engine.put_file_bytes(&id(&f.st), &bytes).await;
    assert!(
        matches!(&again, Err(BlobPlaneError::Directory(e)) if token(e) == "purge_tombstoned"),
        "{again:?}"
    );
    // Named by the digest of its name alone, a file is taken down as well.
    let bytes = file_of("ANOTHER FILE ");
    let f = s.posts(&s.c, &s.first, "ANOTHER NAME", &bytes, 2200).await;
    let (_, rep) = s
        .takes_down(&s.a, &s.first, &f.st, &f.name_digest, AT_ONCE, 2300)
        .await;
    assert!(rep.bytes_destroyed);
    assert!(!s.holds(&f.digest).await && !s.holds(&f.name_digest).await);
}

/// `m` posts the first room's file in a room of `m`'s own and takes it down there:
/// it is gone in that room, and the first room's file stays, held and served. Once
/// that one goes too, nothing keeps the bytes.
async fn two_rooms(dsn: &str) {
    for (basis, m_first) in [(AT_ONCE, false), (AT_ONCE, true), (WINDOWED, false)] {
        let s = Scene::new(dsn).await;
        let bytes = file_of(&format!("ONE FILE IN TWO ROOMS {basis} {m_first} "));
        let theirs = async || s.posts(&s.c, &s.first, "of c", &bytes, 2000).await;
        let (of_c, of_m) = if m_first {
            let m = s.posts(&s.m, &s.second, "of m", &bytes, 2000).await;
            (theirs().await, m)
        } else {
            let c = theirs().await;
            (c, s.posts(&s.m, &s.second, "of m", &bytes, 2000).await)
        };
        // m has no duty in the first room.
        let there = s
            .notice(&s.m, &s.second, &of_c.st, &of_c.digest, basis, 2050)
            .await;
        let refused = s.b.engine.takedown_tombstone(&there).await;
        assert_eq!(
            token(&refused.expect_err("another room's row")),
            "takedown_unauthorised"
        );

        let (n, rep) = s
            .takes_down(&s.m, &s.second, &of_m.st, &of_m.digest, basis, 2100)
            .await;
        if basis == WINDOWED {
            assert!(!rep.bytes_destroyed && rep.kept_for.is_empty(), "{rep:?}");
        } else {
            // Its name went; the bytes stay for the other room's row, and the host
            // is told so.
            assert_eq!(rep.kept_for, [hex::encode(id(&of_c.st).0)], "{rep:?}");
        }
        let stays = async |when: &str| {
            assert!(s.holds(&of_c.digest).await, "{basis}, {when}: held");
            assert!(
                s.serves(&s.r, &of_c.st, &of_c.digest).await,
                "{basis}, {when}"
            );
            assert!(s.gives(&s.r, &of_c.st, "of c").await, "{basis}, {when}");
            assert_eq!(
                s.offer(&s.r, &of_c.digest, 20_000).await,
                "own_receipt_pending",
                "{basis}, {when}"
            );
            let e = &s.b.engine;
            assert_eq!(e.purge_withheld(&of_c.digest).await.unwrap(), None);
            assert!(e.file_bytes(&of_c.digest).await.unwrap().is_some());
            // And nothing of it under m's.
            assert!(
                !s.serves(&s.b, &of_m.st, &of_m.digest).await,
                "{basis}, {when}"
            );
            assert!(!s.gives(&s.b, &of_m.st, "of m").await, "{basis}, {when}");
        };
        stays("taken down in m's room").await;
        day(31);
        if basis == WINDOWED {
            let done = s.finalizes(&n).await;
            assert_eq!(done.blobs_evicted, 0, "{done:?}");
            assert_eq!(done.kept_for, [hex::encode(id(&of_c.st).0)]);
            stays("after the window").await;
        }
        day(0);
        // c takes their own back: the row taken down in m's room keeps nothing.
        s.takes_back(&s.c, &s.first, &of_c.st, 2200).await;
        assert!(
            !s.holds(&of_c.digest).await,
            "{basis}: nothing keeps them now"
        );
    }
}

/// A file posted twice in one room goes with one notice, whichever row it names.
async fn twice_in_a_room(dsn: &str) {
    for basis in [AT_ONCE, WINDOWED] {
        let s = Scene::new(dsn).await;
        let bytes = file_of("POSTED TWICE IN ONE ROOM ");
        let one = s.posts(&s.c, &s.first, "NAME OF ONE", &bytes, 2000).await;
        let two = s.posts(&s.r, &s.first, "NAME OF TWO", &bytes, 2001).await;
        let (n, _) = s
            .takes_down(&s.a, &s.first, &one.st, &one.digest, basis, 2100)
            .await;
        for f in [&one, &two] {
            assert!(!s.serves(&s.b, &f.st, &f.digest).await, "{basis}");
        }
        // A takedown that can still be reversed is no verdict yet.
        let word = if basis == AT_ONCE {
            "taken_down"
        } else {
            "wait_row"
        };
        assert_eq!(s.offer(&s.r, &one.digest, 20_000).await, word, "{basis}");
        assert!(!s.gives(&s.r, &one.st, "NAME OF ONE").await);
        assert!(!s.gives(&s.r, &two.st, "NAME OF TWO").await);
        let e = &s.b.engine;
        assert!(e.file_bytes(&one.digest).await.unwrap().is_none());
        assert!(
            basis == AT_ONCE || e.purge_withheld(&one.digest).await.unwrap().is_some(),
            "{basis}"
        );
        if basis == WINDOWED {
            assert!(s.holds(&one.digest).await);
            day(31);
            let done = s.finalizes(&n).await;
            assert_eq!(
                (done.blobs_evicted, done.disclosures_cut),
                (1, 2),
                "{done:?}"
            );
        }
        assert!(!s.holds(&one.digest).await, "{basis}");
        for name in ["NAME OF ONE", "NAME OF TWO"] {
            assert_ne!(s.on_disk(name), Some(true), "{basis}: {name}");
        }
    }
}

/// `by`'s message, valid and signed, that states `digest` beside the digest of its own
/// words: the message, and its own digest.
async fn states_too(
    s: &Scene,
    by: &Person,
    words: &str,
    digest: [u8; 32],
    at: u64,
) -> (Vec<u8>, [u8; 32]) {
    let d = content_row(
        &by.pen,
        "chat:message:v1",
        &Value::Map(vec![(t("text"), t(words))]),
        &s.first.facts(at),
    )
    .expect("message");
    let Value::Map(mut p) = cde::decode(&d.draft.payload).expect("payload") else {
        panic!("the payload is a map");
    };
    let mut stated = 0;
    for (_, v) in p.iter_mut().filter(|(k, _)| *k == t("body")) {
        let Value::Map(body) = v else {
            panic!("the body is a map");
        };
        for (_, x) in body.iter_mut() {
            if let Value::Array(a) = x {
                stated += 1;
                a.push(Value::Bytes(digest.to_vec()));
                a.sort_by_key(|v| v.as_bytes().map(<[u8]>::to_vec));
            }
        }
    }
    assert!(stated > 0, "it states the digest");
    let pen = &by.pen;
    let e = draft_row(
        &pen.kid,
        &pen.iss,
        &pen.iss,
        "scores",
        "chat:.",
        &sorted_map(p),
    )
    .expect("draft");
    let st = sign(by, &e).await;
    let with = erasable::with_disclosures(&st, &d.disclosures.disclosures).expect("presented");
    put(&s.b.engine, &with, "a message that states more").await;
    (st, d.disclosures.digests()[0])
}

/// A member's message states the digest of somebody else's words beside its own.
/// Taken down, by a notice or by a report, it takes nothing of the other's with it.
async fn a_stated_digest(dsn: &str) {
    let s = Scene::new(dsn).await;
    let w = "WORDS OF SOMEBODY ELSE";
    let (says, d) = s.says(&s.c, &s.first, w, 2000).await;
    let theirs = d.disclosures.digests()[0];
    for basis in [AT_ONCE, WINDOWED] {
        let at = if basis == AT_ONCE { 2100 } else { 2200 };
        let (st, own) = states_too(&s, &s.r, "JUNK", theirs, at).await;
        assert!(s.gives(&s.c, &st, "JUNK").await);
        let (n, _) = s
            .takes_down(&s.a, &s.first, &st, &own, basis, at + 50)
            .await;
        assert!(!s.gives(&s.c, &st, "JUNK").await, "{basis}");
        assert!(s.gives(&s.r, &says, w).await, "{basis}: the other's stay");
        day(31);
        if basis == WINDOWED {
            assert_eq!(s.finalizes(&n).await.disclosures_cut, 1);
        }
        day(0);
        assert!(s.gives(&s.r, &says, w).await, "{basis}: and are not cut");
    }
    // A report on such a message, closed with nobody to defend it.
    let (st, _) = states_too(&s, &s.r, "JUNK AGAIN", theirs, 2300).await;
    let n = reported(&s, &s.r, &st, 2350).await;
    assert!(!s.gives(&s.c, &st, "JUNK AGAIN").await);
    assert!(s.gives(&s.r, &says, w).await, "a report: the other's stay");
    day(34);
    assert_eq!(s.finalizes(&n).await.disclosures_cut, 1);
    assert!(s.gives(&s.r, &says, w).await, "and are not cut");
    day(0);
}

/// `b` reports `st` of `author` in the first room, nobody defends it, and `b`'s node
/// marks it when the window has closed (day 3).
async fn reported(s: &Scene, author: &Person, st: &[u8], at: u64) -> RowId {
    let flag = content_class_flag(
        &s.b.pen,
        &RoomAct {
            kind: GroupKind::Community,
            group: &s.first.group,
            head: &s.first.head,
            voice: RoomVoice::Public,
            asserted_at_ms: at,
        },
        &Flag {
            after: &[],
            item: &id(st).0,
            author: &author.pen.iss,
            class: "reported",
        },
    )
    .expect("flag");
    let n = put(&s.b.engine, &sign(&s.b, &flag).await, "a report").await;
    day(3);
    let dir = s.b.engine.federation_directory();
    let gid = group_id32(&s.first.group).expect("room");
    let now = ciris_persist::host::clock::now();
    let marked = members_action_tombstone(dir.as_ref(), &gid, &n, &s.b.pen.iss, now)
        .await
        .expect("undefended");
    assert!(marked.tombstoned && marked.item == id(st), "{marked:?}");
    let again = members_action_tombstone(dir.as_ref(), &gid, &n, &s.b.pen.iss, now).await;
    assert!(!again.expect("held").tombstoned);
    n
}

/// An undefended report takes the row it names, and no other: a message's words, a file
/// with its name. The same file in another row of the room stays there, with its bytes:
/// nobody was asked about that row.
async fn a_report(dsn: &str) {
    let s = Scene::new(dsn).await;
    let w = "WORDS SOMEBODY REPORTED";
    let (says, _) = s.says(&s.c, &s.first, w, 2000).await;
    let bytes = file_of("A FILE SOMEBODY REPORTED ");
    let one = s.posts(&s.c, &s.first, "REPORTED NAME", &bytes, 2001).await;
    let two = s.posts(&s.r, &s.first, "THE SAME FILE", &bytes, 2002).await;
    let of_m = s.posts(&s.m, &s.second, "of m", &bytes, 2003).await;
    let on_words = reported(&s, &s.c, &says, 2100).await;
    day(0);
    let on_file = reported(&s, &s.c, &one.st, 2101).await;
    assert!(!s.gives(&s.r, &says, w).await);
    assert!(!s.serves(&s.r, &one.st, &one.digest).await);
    assert!(!s.gives(&s.r, &one.st, "REPORTED NAME").await);
    assert!(s.serves(&s.c, &two.st, &two.digest).await, "r's own row");
    assert!(s.gives(&s.c, &two.st, "THE SAME FILE").await);
    assert!(s.serves(&s.b, &of_m.st, &of_m.digest).await, "m's room");
    day(34);
    assert_eq!(s.finalizes(&on_words).await.disclosures_cut, 1);
    let done = s.finalizes(&on_file).await;
    assert_eq!(
        (done.blobs_evicted, done.disclosures_cut),
        (0, 1),
        "{done:?}"
    );
    let mut kept = [&two, &of_m].map(|f| hex::encode(id(&f.st).0));
    kept.sort_unstable();
    assert_eq!(done.kept_for, kept);
    for mark in [w, "REPORTED NAME"] {
        assert_ne!(s.on_disk(mark), Some(true), "{mark}");
    }
    assert!(s.gives(&s.c, &two.st, "THE SAME FILE").await);
    assert!(s.serves(&s.b, &of_m.st, &of_m.digest).await && s.holds(&of_m.digest).await);
    day(0);
}

/// A report went undefended and its item is marked, and then something answers it: its
/// reporter takes it back, or a moderator withholds the item and takes that back. The item
/// is shown again, so its bytes are given again, and the delete at the end of the 30 days
/// destroys nothing.
async fn a_report_answered_later(dsn: &str, by_its_reporter: bool) {
    let s = Scene::new(dsn).await;
    let bytes = file_of("A FILE REPORTED AND KEPT ");
    let f = s.posts(&s.c, &s.first, "KEPT NAME", &bytes, 2000).await;
    let n = reported(&s, &s.c, &f.st, 2100).await;
    assert!(!s.serves(&s.r, &f.st, &f.digest).await);
    let dir = s.b.engine.federation_directory();
    if by_its_reporter {
        let report = dir.edition2_voices(&n).await.expect("held");
        s.takes_back(&s.b, &s.first, &report[0], 2200).await;
    } else {
        let act = RoomAct {
            kind: GroupKind::Community,
            group: &s.first.group,
            head: &s.first.head,
            voice: RoomVoice::Public,
            asserted_at_ms: 2200,
        };
        let withhold = Flag {
            after: &[],
            item: &id(&f.st).0,
            author: &s.c.pen.iss,
            class: "infohazard",
        };
        let d = content_class_flag(&s.a.pen, &act, &withhold).expect("a withhold");
        let st = sign(&s.a, &d).await;
        put(&s.b.engine, &st, "a withhold").await;
        s.takes_back(&s.a, &s.first, &st, 2201).await;
    }
    assert!(
        s.serves(&s.r, &f.st, &f.digest).await,
        "{by_its_reporter}: given again"
    );
    assert!(s.gives(&s.r, &f.st, "KEPT NAME").await);
    day(34);
    let done = s.finalizes(&n).await;
    assert!(done.voided && done.blobs_evicted == 0, "{done:?}");
    assert!(s.serves(&s.r, &f.st, &f.digest).await && s.holds(&f.digest).await);
    day(0);
}

async fn a_report_taken_back_later(dsn: &str) {
    a_report_answered_later(dsn, true).await;
}

async fn a_withhold_taken_back_later(dsn: &str) {
    a_report_answered_later(dsn, false).await;
}

/// A notice by somebody with no seat in the room, over a roster change this node does not
/// hold, stops no page. One that a member's receipt names may be the notice of a holder who
/// has left since, and a receipt keeps such a notice in force: the item waits for the change.
async fn a_notice_that_was_received(dsn: &str) {
    let s = Scene::new(dsn).await;
    let (says, words) = s.says(&s.c, &s.first, "WORDS UNDER A NOTICE", 2000).await;
    let over = Room {
        group: s.first.group.clone(),
        head: world::fresh(),
    };
    let digest = words.disclosures.digests()[0];
    let n = s.notice(&s.m, &over, &says, &digest, WINDOWED, 2100).await;
    let dir = s.b.engine.federation_directory();
    let gid = group_id32(&s.first.group).expect("room");
    let page = async || {
        let now = ciris_persist::host::clock::now().timestamp_millis();
        let got = items_view(dir.as_ref(), &gid, &[id(&says)], &s.r.pen.iss, now).await;
        got.expect("the page").remove(0).1
    };
    assert_eq!(page().await, PageItem::Shown);
    let dimension = "act:ack:v1";
    let ack = Value::Array(vec![ciris_verify_core::edition2::row_ref(&n.0)]);
    let members = vec![
        (t("author"), t(&s.r.pen.iss)),
        (t("dimension"), t(dimension)),
        (t("asserted_at"), Value::Uint(2200)),
        (t("cohort_scope"), t("community")),
        (t("community_id"), t(&s.first.group)),
        (
            t("refs"),
            sorted_map(vec![(t("also"), sorted_map(vec![(t("ack"), ack)]))]),
        ),
    ];
    let family = ciris_persist::federation::edition2::emit::family_of_dimension(dimension);
    let (me, family) = (&s.r.pen, family.expect("family"));
    let d = draft_row(
        &me.kid,
        &me.iss,
        &me.iss,
        "scores",
        &family,
        &sorted_map(members),
    );
    let receipt = sign(&s.r, &d.expect("a receipt")).await;
    put(&s.b.engine, &receipt, "a receipt").await;
    let rows = vec![RowId(over.head)];
    assert_eq!(page().await, PageItem::Undecided { rows });
}

/// The members lift a takedown of an item that a report had taken before. It is not in plain
/// view again, and no longer gone: whoever consents sees it, and nothing is destroyed.
async fn a_lifted_takedown_of_a_reported_item(dsn: &str) {
    let s = Scene::new(dsn).await;
    let bytes = file_of("A FILE REPORTED, TAKEN DOWN AND LIFTED ");
    let f = s.posts(&s.c, &s.first, "LIFTED NAME", &bytes, 2000).await;
    let report = reported(&s, &s.c, &f.st, 2100).await;
    let now = || ciris_persist::host::clock::now().timestamp_millis();
    let at = || u64::try_from(now()).expect("after 1970");
    let n = s
        .notice(&s.a, &s.first, &f.st, &f.digest, WINDOWED, at())
        .await;
    let dir = s.b.engine.federation_directory();
    let gid = group_id32(&s.first.group).expect("room");
    let page = async || {
        let got = items_view(dir.as_ref(), &gid, &[id(&f.st)], &s.r.pen.iss, now()).await;
        got.expect("the page").remove(0).1
    };
    let state = async || {
        let read = report_state(dir.as_ref(), &gid, &report, None, now()).await;
        read.expect("the report")
    };
    // What a consent has to answer, or nothing: then none opens it.
    let asks = |got: PageItem| match got {
        PageItem::Held { flags, classes } if flags.is_empty() => classes,
        got => panic!("held, and not by a withhold: {got:?}"),
    };
    assert!(asks(page().await).is_empty(), "gone");
    let act = RoomAct {
        kind: GroupKind::Community,
        group: &s.first.group,
        head: &s.first.head,
        voice: RoomVoice::Public,
        asserted_at_ms: at(),
    };
    for p in [&s.b, &s.c, &s.r] {
        let no = objection_raised(&p.pen, &act, &n.0, None).expect("an objection");
        put(&s.b.engine, &sign(p, &no).await, "an objection").await;
    }
    assert_eq!(state().await, ReportState::Gated);
    assert!(!asks(page().await).is_empty(), "a consent opens it");
    day(34);
    let done = s.finalizes(&report).await;
    assert!(done.voided && done.blobs_evicted == 0, "{done:?}");
    assert!(s.holds(&f.digest).await);
    // A report made after the lift names what lifted it, and is a new matter: nobody defends
    // the item, and it goes.
    let names = new_report_names(dir.as_ref(), &gid, &id(&f.st)).await;
    let names = names.expect("names").cites;
    let names: Vec<[u8; 32]> = names.iter().map(|r| r.0).collect();
    assert_eq!(names.len(), 3, "the three objections");
    let flag = Flag {
        after: &names,
        item: &id(&f.st).0,
        author: &s.c.pen.iss,
        class: "reported",
    };
    let act = RoomAct {
        asserted_at_ms: at(),
        ..act
    };
    let flag = content_class_flag(&s.r.pen, &act, &flag).expect("flag");
    let anew = put(&s.b.engine, &sign(&s.r, &flag).await, "a new report").await;
    let open = open_reports(dir.as_ref(), &gid, now()).await.expect("read");
    assert_eq!(
        open.open.iter().map(|o| o.report).collect::<Vec<_>>(),
        [anew]
    );
    day(37);
    let read = report_state(dir.as_ref(), &gid, &anew, None, now()).await;
    assert_eq!(read.expect("read"), ReportState::Removed);
    assert!(asks(page().await).is_empty(), "gone");
    day(0);
}

/// `by`'s large file in `r`, whole on `b`'s node: its row and the digest of its name.
async fn large(
    s: &Scene,
    by: &Person,
    r: &Room,
    name: &str,
    bytes: &[u8],
    at: u64,
) -> (Vec<u8>, [u8; 32], PlannedFile) {
    large_in(s, by, r, name, bytes, 10_000, at).await
}

/// The same, in pieces of `piece` bytes.
async fn large_in(
    s: &Scene,
    by: &Person,
    r: &Room,
    name: &str,
    bytes: &[u8],
    piece: usize,
    at: u64,
) -> (Vec<u8>, [u8; 32], PlannedFile) {
    let sid = format!("file-{}", hex::encode(sha(&world::fresh())));
    let plan = plan_file(&sid, bytes, piece, None).expect("plan");
    let leaves = plan.leaves();
    let head = by
        .engine
        .sign_stream_sth(&sid, &leaves, leaves.len() as u64);
    let head = head.await.expect("a head");
    let public = FileBody::Public {
        format: "application/octet-stream",
        name,
        codec: None,
    };
    let d = file_row(
        &by.pen,
        FileAddress::Stream(&sid),
        plan.size,
        None,
        &public,
        &r.facts(at),
    )
    .expect("file row");
    let st = sign(by, &d.draft).await;
    s.hold(&st, &d).await;
    let e = &s.b.engine;
    let kept = e.put_file_manifest(&id(&st), &plan.manifest, &head).await;
    assert!(matches!(kept, Ok(ManifestOutcome::Stored(_))), "{kept:?}");
    for (i, c) in plan.chunks.iter().enumerate() {
        e.put_file_chunk(&id(&st), i as u64, c)
            .await
            .expect("chunk");
    }
    (st, d.disclosures.digests()[0], plan)
}

/// A large file has no digest of its own in its row: a notice names it by the digest
/// of its name. Its list and its pieces go with it, but for a piece another file has.
async fn a_large_file(dsn: &str) {
    for basis in [AT_ONCE, WINDOWED] {
        let s = Scene::new(dsn).await;
        let e = &s.b.engine;
        let bytes: Vec<u8> = (0..45_000u32).map(|i| (i / 7 % 251) as u8).collect();
        let (st, name, plan) = large(&s, &s.c, &s.first, "A LARGE FILE", &bytes, 2000).await;
        // m's own large file begins with the same piece.
        let mut other = bytes[..10_000].to_vec();
        other.extend_from_slice(&file_of("ANOTHER END "));
        let (of_m, _, theirs) = large(&s, &s.m, &s.second, "of m", &other, 2001).await;
        assert_eq!(sha(&plan.chunks[0]), sha(&theirs.chunks[0]), "in common");
        assert!(plan.chunks.len() >= 4, "{}", plan.chunks.len());
        assert_eq!(e.read_file(&id(&st), &[]).await.unwrap().unwrap(), bytes);

        let (n, rep) = s.takes_down(&s.a, &s.first, &st, &name, basis, 2100).await;
        assert_eq!(rep.bytes_destroyed, basis == AT_ONCE, "{rep:?}");
        let row = id(&st);
        assert!(e.read_file(&row, &[]).await.unwrap().is_none(), "{basis}");
        assert!(e.file_chunk(&row, 1).await.unwrap().is_none(), "{basis}");
        assert!(e.file_manifest(&row).await.unwrap().is_none(), "{basis}");
        let again = e.put_file_chunk(&row, 1, &plan.chunks[1]).await;
        let refused = |e: &ChunkError| match e {
            ChunkError::Plane(e) => {
                matches!(&**e, BlobPlaneError::Directory(e) if token(e) == "purge_tombstoned")
            }
            _ => false,
        };
        assert!(again.as_ref().is_err_and(refused), "{basis}: {again:?}");
        if basis == WINDOWED {
            assert!(s.holds(&sha(&plan.chunks[1])).await, "kept for the window");
            day(31);
            let done = s.finalizes(&n).await;
            // The list and every piece but the one m's file has.
            let want = plan.chunks.len() as u64;
            assert_eq!((done.blobs_evicted, done.disclosures_cut), (want, 1));
        }
        for c in &plan.chunks[1..] {
            assert!(!s.holds(&sha(c)).await, "{basis}: a piece is left");
        }
        assert!(!s.holds(&sha(&plan.manifest)).await, "{basis}: the list");
        assert_eq!(
            e.read_file(&id(&of_m), &[]).await.unwrap().unwrap(),
            other,
            "{basis}: m's file is whole"
        );
    }
}

/// A takedown that an earlier version carried out marked the file's digest alone: the
/// row gives nothing all the same, its name included.
async fn an_earlier_mark(dsn: &str) {
    use ciris_persist::federation::steward_purge::{
        origin, selection_digest, PurgeExecution, PurgePlane, PurgeTombstone,
    };
    let s = Scene::new(dsn).await;
    let bytes = file_of("TAKEN DOWN BY AN EARLIER VERSION ");
    let f = s.posts(&s.c, &s.first, "ITS OLD NAME", &bytes, 2000).await;
    let of_m = s.posts(&s.m, &s.second, "of m", &bytes, 2001).await;
    let n = s
        .notice(&s.a, &s.first, &f.st, &f.digest, WINDOWED, 2100)
        .await;
    let (notice_id, sha) = (hex::encode(n.0), hex::encode(f.digest));
    let at = ciris_persist::host::clock::now();
    let dir = s.b.engine.federation_directory();
    dir.purge_put_execution(
        &PurgeExecution {
            notice_id: notice_id.clone(),
            selection_digest: selection_digest(&[format!("blob:{sha}").as_str()]),
            claimant_key_id: s.a.pen.iss.clone(),
            legal_basis: WINDOWED.to_owned(),
            record_count: 1,
            notice_jcs: String::new(),
            cosignatures_json: "[]".to_owned(),
            executed_by: s.b.pen.iss.clone(),
            origin: origin::REPLICATED.to_owned(),
            executed_at: at,
            admitted_at: at,
            finalized_at: None,
        },
        &[PurgeTombstone {
            notice_id,
            ordinal: 0,
            plane: PurgePlane::Blob,
            record_ref: sha,
            derived_from: None,
        }],
    )
    .await
    .expect("as an earlier version wrote it");
    assert!(!s.serves(&s.r, &f.st, &f.digest).await && !s.gives(&s.r, &f.st, "ITS OLD NAME").await);
    assert!(
        s.serves(&s.b, &of_m.st, &of_m.digest).await,
        "another room's file is given again"
    );
    day(31);
    let done = s.finalizes(&n).await;
    assert_eq!(
        (done.blobs_evicted, done.disclosures_cut),
        (0, 1),
        "{done:?}"
    );
    assert_ne!(s.on_disk("ITS OLD NAME"), Some(true));
    assert!(s.serves(&s.b, &of_m.st, &of_m.digest).await && s.holds(&of_m.digest).await);
    day(0);
}

/// A file that is also a piece of a large file: once the large one is gone, by its author
/// or by a takedown, the piece's place in the stream is on record still, and holds the
/// bytes for nobody.
async fn a_piece_on_record(dsn: &str) {
    for by_takedown in [false, true] {
        let s = Scene::new(dsn).await;
        let piece = file_of("A PIECE ON RECORD ");
        let whole = [piece.clone(), file_of("AND THE REST ")].concat();
        let (c, r, size) = (&s.c, &s.first, piece.len());
        let (st, name, plan) = large_in(&s, c, r, "THE LARGE ONE", &whole, size, 2000).await;
        assert_eq!(plan.chunks[0], piece);
        let f = s.posts(&s.c, &s.first, "THE SMALL ONE", &piece, 2001).await;
        if by_takedown {
            s.takes_down(&s.a, &s.first, &st, &name, AT_ONCE, 2050)
                .await;
        } else {
            s.takes_back(&s.c, &s.first, &st, 2050).await;
        }
        assert!(s.holds(&f.digest).await, "the small file has them");
        let (_, rep) = s
            .takes_down(&s.a, &s.first, &f.st, &f.digest, AT_ONCE, 2200)
            .await;
        assert!(rep.kept_for.is_empty(), "{rep:?}");
        assert!(!s.holds(&f.digest).await, "{by_takedown}: {rep:?}");
        let given = s.b.engine.file_bytes(&f.digest).await;
        assert!(given.expect("read").is_none(), "{by_takedown}");
    }
}

/// `m` states `c`'s file in a room of `m`'s own, and takes that row back by a withdrawal
/// that names a row nobody ever sends. That holds up no takedown, and no sweep.
async fn a_withdrawal_that_waits(dsn: &str) {
    let s = Scene::new(dsn).await;
    let bytes = file_of("A WITHDRAWAL THAT WAITS ");
    let f = s.posts(&s.c, &s.first, "OF C", &bytes, 2000).await;
    let of_m = s.posts(&s.m, &s.second, "OF M", &bytes, 2001).await;
    let back = Retraction {
        target_statement: &of_m.st,
        head: &[0x99; 32],
        voice: RoomVoice::Public,
        asserted_at_ms: 2050,
    };
    let back = content_withdraw(&s.m.pen, &back).expect("withdrawal");
    put(&s.b.engine, &sign(&s.m, &back).await, "it is held").await;
    let n = s
        .notice(&s.a, &s.first, &f.st, &f.digest, AT_ONCE, 2100)
        .await;
    let other = file_of("ANOTHER ");
    let other = s.posts(&s.c, &s.first, "ANOTHER ONE", &other, 2002).await;
    s.notice(&s.a, &s.first, &other.st, &other.digest, AT_ONCE, 2101)
        .await;
    let swept = s.b.engine.takedown_sweep().await.expect("swept");
    assert_eq!((swept.executed.len(), swept.skipped.len()), (2, 0));
    assert!(!s.holds(&other.digest).await, "the other file went");
    assert!(!s.gives(&s.r, &f.st, "OF C").await);
    assert_ne!(s.on_disk("OF C"), Some(true));
    let done = s.finalizes(&n).await;
    assert!(done.already_finalized, "nothing is left open: {done:?}");
    // `m`'s row still has the bytes, and the host was told whose they are.
    let of_f = |r: &&TakedownReport| r.notice_id == hex::encode(n.0);
    let rep = swept.executed.iter().find(of_f).expect("reported");
    assert_eq!(rep.kept_for, [hex::encode(id(&of_m.st).0)]);
}

/// A takedown that destroys on receipt, marked while a change about its signer cannot be
/// read yet: nothing is given from then on, and once the change can be read the next
/// sweep destroys what the first could not.
async fn a_delete_that_waited(dsn: &str) {
    use ciris_persist::ask::produce::{counted_removal, Change, VoiceEntries};
    let s = Scene::new(dsn).await;
    let bytes = file_of("DESTROYED LATER ");
    let f = s.posts(&s.c, &s.first, "ITS NAME", &bytes, 2000).await;
    let change = |of: &str, further: &[[u8; 32]], at: u64| {
        let change = Change {
            kind: GroupKind::Community,
            group: &s.first.group,
            member: of,
            head: &s.first.head,
            further_heads: further,
            effective_at_ms: at,
            asserted_at_ms: at,
            voice: RoomVoice::Public,
            voice_entries: VoiceEntries::NoneCited,
        };
        counted_removal(&s.r.pen, &change, at, &[], None).expect("a removal")
    };
    // `r` asks for `c`'s removal, then for `a`'s, naming the first, which comes late. Each
    // stays in one voice.
    let late = sign(&s.r, &change(&s.c.pen.iss, &[], 2050)).await;
    let about_a = sign(&s.r, &change(&s.a.pen.iss, &[id(&late).0], 2060)).await;
    put(&s.b.engine, &about_a, "a change about the signer").await;
    let (n, rep) = s
        .takes_down(&s.a, &s.first, &f.st, &f.digest, AT_ONCE, 2100)
        .await;
    assert!(rep.tombstoned && !rep.bytes_destroyed, "{rep:?}");
    assert!(!s.serves(&s.r, &f.st, &f.digest).await && s.holds(&f.digest).await);
    put(&s.b.engine, &late, "what it named").await;
    let swept = s.b.engine.takedown_sweep().await.expect("swept");
    assert_eq!(swept.executed.len(), 1, "{swept:?}");
    let [again] = &swept.executed[..] else {
        panic!("{swept:?}")
    };
    assert!(!again.tombstoned && again.bytes_destroyed, "{again:?}");
    assert!(!s.holds(&f.digest).await);
    assert!(s.finalizes(&n).await.already_finalized);
    let swept = s.b.engine.takedown_sweep().await.expect("swept");
    assert!(swept.executed.is_empty(), "done is done: {swept:?}");
}

/// A large file one piece of which another room's file has: the host is told.
async fn a_large_file_is_reported_kept(dsn: &str) {
    let s = Scene::new(dsn).await;
    let mut bytes = file_of("IN COMMON ");
    let mut other = bytes.clone();
    bytes.extend_from_slice(b"ONE END");
    other.extend_from_slice(b"ANOTHER END");
    let (st, name, plan) = large(&s, &s.c, &s.first, "OF C", &bytes, 2000).await;
    let (of_m, _, _) = large(&s, &s.m, &s.second, "OF M", &other, 2001).await;
    let (_, rep) = s
        .takes_down(&s.a, &s.first, &st, &name, AT_ONCE, 2100)
        .await;
    assert!(s.holds(&sha(&plan.chunks[0])).await, "m's file has it too");
    assert_eq!(rep.kept_for, [hex::encode(id(&of_m).0)], "{rep:?}");
}

/// A file whose bytes are in its row, inside the window of a takedown: the node's own
/// host is not given them either, and has them again when it is reversed.
async fn a_small_file_on_the_own_screen(dsn: &str) {
    let s = Scene::new(dsn).await;
    let bytes = b"SMALL BYTES IN THE ROW ITSELF";
    let digest = sha(bytes);
    let public = FileBody::Public {
        format: "text/plain",
        name: "SMALL NAME",
        codec: None,
    };
    let at = format!("sha256:{}", hex::encode(digest));
    let d = file_row(
        &s.c.pen,
        FileAddress::Digest(&at),
        bytes.len() as u64,
        Some(bytes),
        &public,
        &s.first.facts(2000),
    )
    .expect("file row");
    let st = sign(&s.c, &d.draft).await;
    s.hold(&st, &d).await;
    let shown = async || {
        let own = s.b.engine.row_payload_opened(&id(&st)).await.expect("read");
        let own = cde::encode(&own.expect("the row is held"));
        let has = |w: &[u8]| own.windows(w.len()).any(|x| x == w);
        (has(bytes), has(b"SMALL NAME"))
    };
    assert_eq!(shown().await, (true, true));
    let (n, _) = s
        .takes_down(&s.a, &s.first, &st, &digest, WINDOWED, 2100)
        .await;
    assert_eq!(shown().await, (false, false));
    s.reverses(&s.r, &s.first, &n, 2200).await;
    assert_eq!(shown().await, (true, true));
}

/// The records of a members' removal are lost (CIRISPersist#1389). A peer's copy is taken in again, and the takedown
/// sweep passes over such a removal. The same call that a host made for the closed window does all of it once more,
/// unless the header is still there. The records are taken away below every door, so this is for the stores of a device.
#[test]
fn a_removal_whose_records_are_lost() {
    big(|| async { Box::pin(a_removal_that_was_lost("sqlite::memory:")).await });
}

async fn a_removal_that_was_lost(dsn: &str) {
    let s = Scene::new(dsn).await;
    let bytes = b"A SMALL FILE THE MEMBERS REMOVED";
    let public = FileBody::Public {
        format: "text/plain",
        name: "REMOVED NAME",
        codec: None,
    };
    let d = file_row(
        &s.c.pen,
        FileAddress::Digest(&format!("sha256:{}", hex::encode(sha(bytes)))),
        bytes.len() as u64,
        Some(bytes),
        &public,
        &s.first.facts(2000),
    )
    .expect("file row");
    let st = sign(&s.c, &d.draft).await;
    s.hold(&st, &d).await;
    let n = reported(&s, &s.c, &st, 2100).await;
    let e = &s.b.engine;
    let dir = e.federation_directory();
    let gid = group_id32(&s.first.group).expect("room");
    let held = async || {
        let voices = dir.edition2_voices(&id(&st)).await;
        !voices.expect("voices").is_empty()
    };
    let refused = async || {
        let again = e.put_edition2_statement(&st, None).await;
        again.is_err_and(|e| e.to_string().contains("purge_tombstoned"))
    };
    day(34);
    assert_eq!(s.finalizes(&n).await.rows_dropped, 1);
    assert!(!held().await && refused().await);
    let notice = hex::encode(n.0);
    for header in [false, true] {
        lose_a_purge::lose_a_purge(e, &notice, header).await;
        // without a header nothing that is held says that there was a purge
        let said = match header {
            true => "none",
            false => {
                "TombstonesMissing { said: 2, held: 0 }, AskForTheRemovalAgain, community_standards"
            }
        };
        lose_a_purge::trouble_is(e, &notice, said).await;
        put(e, &st, "a peer's copy").await;
        let sweep = e.takedown_sweep().await.expect("sweep");
        assert!(sweep.executed.is_empty() && held().await);
        let now = ciris_persist::host::clock::now();
        let marked = members_action_tombstone(dir.as_ref(), &gid, &n, "x", now).await;
        // with the header there the tombstones are written all the same, but "done" stays, and the row stays held
        assert_eq!(marked.expect("removed").records.len(), 2);
        assert!(refused().await, "{header}");
        day(if header { 68 } else { 34 });
        let end = s.finalizes(&n).await;
        assert_eq!(
            (end.already_finalized, end.rows_dropped),
            (!header, u64::from(header))
        );
        assert_eq!(held().await, !header);
    }
    day(0);
}

/// The header of a takedown that was carried out to its end cannot be read any more. It is made again from the held notice, as it
/// was; whether it was done nobody knows, so the sweep carries it out once more, and the host is told which rows went. A row that
/// came back while the takedown was not in force goes only if it is in force again.
#[cfg(feature = "ceg-under-test")]
#[test]
fn a_takedown_whose_header_is_damaged_is_carried_out_again() {
    for again_in_force in [true, false] {
        big(move || async move {
            Box::pin(a_header_that_is_damaged(again_in_force)).await;
        });
    }
}

#[cfg(feature = "ceg-under-test")]
async fn a_header_that_is_damaged(again_in_force: bool) {
    use ciris_persist::ask::audience::{may_receive, MayReceive};
    use ciris_persist::ask::produce::{resign, ResignRefs};
    use ciris_persist::federation::edition2::emit::family_of_dimension;
    use ciris_persist::store::ceg::{PurgeRemedy, PurgeTrouble};
    use ciris_verify_core::edition2::row_ref;
    let s = Scene::new("sqlite::memory:").await;
    let two = [s.a.pen.iss.as_str(), s.r.pen.iss.as_str()];
    let duties: &[(&str, &[&str])] = &[("moderate", &two), ("takedown", &two)];
    let room = founded(&s.b, &[&s.a, &s.r, &s.c, &s.b], duties).await;
    let bytes = b"A SMALL FILE THAT COMES BACK";
    let digest = sha(bytes);
    let public = FileBody::Public {
        format: "text/plain",
        name: "small.txt",
        codec: None,
    };
    let d = file_row(
        &s.c.pen,
        FileAddress::Digest(&format!("sha256:{}", hex::encode(digest))),
        bytes.len() as u64,
        Some(bytes),
        &public,
        &room.facts(2000),
    )
    .expect("file row");
    let st = sign(&s.c, &d.draft).await;
    s.hold(&st, &d).await;
    let row = id(&st);
    let (n, _) = s
        .takes_down(&s.a, &room, &st, &digest, WINDOWED, 2100)
        .await;
    let notice = hex::encode(n.0);
    let e = &s.b.engine;
    let dir = e.federation_directory();
    let held = async || !dir.edition2_voices(&row).await.expect("read").is_empty();
    let header = async || {
        let header = dir
            .purge_execution(&notice)
            .await
            .expect("the header is read");
        header.expect("the header is there")
    };
    let given = async || {
        let said = may_receive(dir.as_ref(), &row, &s.r.pen.iss).await;
        matches!(said.expect("the gate answers"), MayReceive::Yes)
    };
    let look = async || {
        let mut all = e.purges_to_look_at().await.expect("the list");
        assert!(all.len() < 2, "{all:?}");
        all.pop().map(|p| {
            assert_eq!(p.legal_basis.as_deref(), Some(WINDOWED));
            (p.trouble, p.remedy, p.deleted_again)
        })
    };
    let done_again = |rows: &[RowId]| {
        let rows = rows.iter().map(|r| r.0).collect::<Vec<_>>();
        let trouble = PurgeTrouble::CarriedOutAgain { finished: true };
        Some((trouble, PurgeRemedy::AskAPeerForTheRows, rows))
    };

    // Nobody asked for its end yet. It is made again, nobody is given the row, and no sweep takes it, also past the window
    let first = header().await;
    assert!(lose_a_purge::damage_the_header(e, &notice).await);
    let damaged = look().await.expect("it is told");
    assert_eq!(
        damaged,
        (
            PurgeTrouble::HeaderDamaged,
            PurgeRemedy::AskForItsEnd,
            vec![]
        )
    );
    assert!(!given().await);
    let again = header().await;
    let same = ciris_persist::federation::steward_purge::PurgeExecution {
        executed_at: first.admitted_at,
        origin: again.origin.clone(),
        ..first
    };
    assert_eq!(again, same);
    let listed = dir.list_purge_executions_since(None, 9).await;
    assert_eq!(
        listed.expect("the list is read"),
        std::slice::from_ref(&same)
    );
    for at in [0, 31] {
        day(at);
        e.takedown_sweep().await.expect("sweep");
        assert!(held().await && !given().await, "day {at}");
        let trouble = PurgeTrouble::OpenAgain {
            may_have_ended: false,
        };
        let said = (trouble, PurgeRemedy::AskForItsEnd, vec![]);
        assert_eq!(look().await, Some(said), "day {at}");
    }
    // the host asks
    assert!(!s.finalizes(&n).await.already_finalized);
    assert!(!held().await);
    assert_eq!(look().await, None, "there is nothing to say of it any more");

    // it lapses with its signer's standing, and the row comes back
    let own = id(&s.a.record);
    let left = ResignRefs::PublicRoom {
        head: &room.head,
        voice: Some(&own.0),
        cites: &[],
        trusted_through: &[],
    };
    let left = resign(
        &s.a.pen,
        GroupKind::Community,
        &room.group,
        &left,
        None,
        5000,
    );
    put(
        e,
        &sign(&s.a, &left.expect("draft")).await,
        "the signer leaves",
    )
    .await;
    put(e, &st, "the row comes back").await;
    assert!(held().await && given().await);
    if again_in_force {
        let ack = vec![(
            t("also"),
            sorted_map(vec![(t("ack"), Value::Array(vec![row_ref(&n.0)]))]),
        )];
        let ack = vec![
            (t("author"), t(&s.r.pen.iss)),
            (t("dimension"), t("act:ack:v1")),
            (t("asserted_at"), Value::Uint(3500)),
            (t("cohort_scope"), t("community")),
            (t("community_id"), t(&room.group)),
            (t("refs"), sorted_map(ack)),
        ];
        let family = family_of_dimension("act:ack:v1").expect("family");
        let of = &s.r.pen;
        let ack = draft_row(
            &of.kid,
            &of.iss,
            &of.iss,
            "scores",
            &family,
            &sorted_map(ack),
        );
        put(e, &sign(&s.r, &ack.expect("draft")).await, "a late receipt").await;
    }
    assert_eq!(given().await, !again_in_force);
    e.takedown_sweep().await.expect("sweep");
    assert!(held().await, "it is done, so nothing goes");

    // The header goes bad, and the host had asked for the end: it is carried out once more
    lose_a_purge::damage_the_header(e, &notice).await;
    assert_eq!(given().await, !again_in_force);
    e.takedown_sweep().await.expect("sweep");
    assert_eq!(held().await, !again_in_force);
    assert_eq!(given().await, !again_in_force);
    assert!(s.finalizes(&n).await.already_finalized);
    let went = if again_in_force { &[row][..] } else { &[] };
    assert_eq!(look().await, done_again(went));
    // and once more before the host has looked: nothing goes this time, and what went before is still told
    lose_a_purge::damage_the_header(e, &notice).await;
    e.takedown_sweep().await.expect("sweep");
    assert_eq!(look().await, done_again(went));
    if again_in_force {
        let refused = e.put_edition2_statement(&st, None).await;
        let refused = refused.expect_err("the act stands").to_string();
        assert!(refused.contains("purge_tombstoned"), "{refused}");
    }
    day(0);
}

/// The header goes bad, then the takedown is reversed, and past the window come a sweep and the host's question for the end: nothing is
/// deleted, and the row is given as before the takedown.
#[cfg(feature = "ceg-under-test")]
#[test]
fn a_takedown_reversed_after_its_header_was_damaged_deletes_nothing() {
    big(|| async {
        let s = Scene::new("sqlite::memory:").await;
        let bytes = file_of("A FILE THAT STAYS ");
        let f = s.posts(&s.c, &s.first, "ITS NAME", &bytes, 2000).await;
        let (n, _) = s
            .takes_down(&s.a, &s.first, &f.st, &f.digest, WINDOWED, 2100)
            .await;
        let (e, notice) = (&s.b.engine, hex::encode(n.0));
        lose_a_purge::damage_the_header(e, &notice).await;
        assert!(!s.serves(&s.r, &f.st, &f.digest).await);
        s.reverses(&s.r, &s.first, &n, 2200).await;
        day(31);
        e.takedown_sweep().await.expect("sweep");
        let said = "OpenAgain { may_have_ended: false }, AskForItsEnd, community_standards";
        lose_a_purge::trouble_is(e, &notice, said).await;
        assert!(s.finalizes(&n).await.voided);
        lose_a_purge::trouble_is(e, &notice, "none").await;
        assert!(s.holds(&f.digest).await && s.serves(&s.r, &f.st, &f.digest).await);
        assert!(s.gives(&s.r, &f.st, "ITS NAME").await);
        day(0);
    });
}

/// `c`'s file in the first room, a small one with its bytes in its row.
#[cfg(feature = "ceg-under-test")]
async fn a_file(s: &Scene, bytes: &[u8]) -> Vec<u8> {
    if bytes.len() > 16_384 {
        return s.posts(&s.c, &s.first, "ITS NAME", bytes, 2000).await.st;
    }
    let public = FileBody::Public {
        format: "text/plain",
        name: "ITS NAME",
        codec: None,
    };
    let address = format!("sha256:{}", hex::encode(sha(bytes)));
    let address = FileAddress::Digest(&address);
    let (len, facts) = (bytes.len() as u64, s.first.facts(2000));
    let d = file_row(&s.c.pen, address, len, Some(bytes), &public, &facts).expect("file row");
    let st = sign(&s.c, &d.draft).await;
    s.hold(&st, &d).await;
    st
}

/// The header of a members' removal goes bad before the host asked for its end. It is made again from the report as it was, the gate says
/// "no", and no sweep ends it. The host asks, and it is carried out. Then it goes bad once more, and the sweep carries it out again.
#[cfg(feature = "ceg-under-test")]
#[test]
fn a_removal_whose_header_is_damaged_is_carried_out_again() {
    use ciris_persist::ask::audience::{may_receive, MayReceive};
    for small in [false, true] {
        big(move || async move {
            let s = Scene::new("sqlite::memory:").await;
            let e = &s.b.engine;
            let bytes = match small {
                true => b"A SMALL FILE THE MEMBERS REMOVED".to_vec(),
                false => file_of("A FILE THE MEMBERS REMOVED "),
            };
            let st = a_file(&s, &bytes).await;
            let n = reported(&s, &s.c, &st, 2100).await;
            let (row, notice) = (id(&st), hex::encode(n.0));
            let (dir, to) = (e.federation_directory(), &s.r.pen.iss);
            let first = dir.purge_execution(&notice).await.expect("read");
            let first = first.expect("the header");
            assert!(lose_a_purge::damage_the_header(e, &notice).await);

            // every door says no, and none the damage
            let serve = may_serve(dir.as_ref(), to, &row, &sha(&bytes)).await;
            assert_eq!(serve.expect("asked"), MayServe::No, "small {small}");
            let gate = may_receive(dir.as_ref(), &row, to).await.expect("asked");
            assert_eq!(matches!(gate, MayReceive::No), small, "{gate:?}");
            let again = match small {
                true => format!("{:?}", e.put_edition2_statement(&st, None).await),
                false => format!("{:?}", e.put_file_bytes(&row, &bytes).await),
            };
            assert!(again.contains("purge_tombstoned"), "small {small}: {again}");
            let header = dir.purge_execution(&notice).await.expect("read");
            let as_it_was = ciris_persist::federation::steward_purge::PurgeExecution {
                executed_at: first.admitted_at,
                ..first
            };
            assert_eq!(header, Some(as_it_was));

            // inside its window and past it nothing goes, until the host asks
            for at in [0, 34] {
                day(at);
                e.takedown_sweep().await.expect("sweep");
                let open = "OpenAgain { may_have_ended: false }, AskForItsEnd, community_standards";
                lose_a_purge::trouble_is(e, &notice, open).await;
                assert_ne!(s.on_disk("THE MEMBERS REMOVED"), Some(false));
            }
            assert!(!s.finalizes(&n).await.already_finalized);
            lose_a_purge::trouble_is(e, &notice, "none").await;
            assert_eq!(s.on_disk("THE MEMBERS REMOVED"), Some(false));
            assert!(lose_a_purge::damage_the_header(e, &notice).await);
            e.takedown_sweep().await.expect("sweep");
            let done =
                "CarriedOutAgain { finished: true }, AskAPeerForTheRows, community_standards";
            lose_a_purge::trouble_is(e, &notice, done).await;
            assert_eq!(s.on_disk("THE MEMBERS REMOVED"), Some(false));
            let look = e.purges_to_look_at().await.expect("the list");
            assert!(look[0].deleted_again.is_empty(), "it had gone: {look:?}");
            day(0);
        });
    }
}

/// A members' removal whose header was damaged, and whose reporter took the report back since: nothing is deleted. It is never
/// closed, as on SQLite, since the members can answer otherwise again, however often the host asks.
#[cfg(feature = "ceg-under-test")]
#[test]
fn a_removal_answered_after_its_header_was_damaged_deletes_nothing_and_stays_open() {
    big(|| async {
        let s = Scene::new("sqlite::memory:").await;
        let (e, bytes) = (&s.b.engine, file_of("A FILE THAT WAS REPORTED "));
        let st = a_file(&s, &bytes).await;
        let n = reported(&s, &s.c, &st, 2100).await;
        let notice = hex::encode(n.0);
        lose_a_purge::damage_the_header(e, &notice).await;
        let dir = e.federation_directory();
        let report = dir.edition2_voices(&n).await.expect("held");
        s.takes_back(&s.b, &s.first, &report[0], 2200).await;
        day(34);
        for _ in 0..3 {
            e.takedown_sweep().await.expect("sweep");
            let open = "OpenAgain { may_have_ended: false }, AskForItsEnd, community_standards";
            lose_a_purge::trouble_is(e, &notice, open).await;
            assert!(s.finalizes(&n).await.voided);
            assert!(s.serves(&s.r, &st, &sha(&bytes)).await && s.holds(&sha(&bytes)).await);
        }
        let news = || e.store_news().expect("the CEG store");
        assert!(
            news().unfinished.is_empty(),
            "it is no failure: {:?}",
            news()
        );
        // to ask ends nothing here, so the host can say that it has looked
        assert!(!news().is_well());
        // whether the file is given is for the rule to say, and the store changes nothing about it
        let doors = async || {
            (
                s.serves(&s.r, &st, &sha(&bytes)).await,
                s.gives(&s.r, &st, "ITS NAME").await,
                s.offer(&s.r, &sha(&bytes), bytes.len() as u64).await,
                e.purge_withheld(&sha(&bytes)).await.expect("asked"),
            )
        };
        let before = doors().await;
        assert!(e.purge_was_looked_at(&n.0).await.expect("asked"));
        assert_eq!(doors().await, before);
        assert!(news().is_well(), "{:?}", news());
        lose_a_purge::trouble_is(e, &notice, "none").await;
        day(0);
    });
}

/// A header that was made again is whole, and all the same the host hears of it: by a signal, and in the news from then on, also after a new
/// start. **Nobody had asked for its end: it is told until the host asks, and no sweep deletes anything.** Then it goes bad once more, and since
/// the end was asked for the sweep carries it out: that is told until the host says that it has looked.
#[cfg(feature = "ceg-under-test")]
#[test]
fn a_purge_made_again_is_in_the_news_until_the_host_has_looked() {
    use ciris_persist::store::ceg::Signal;
    big(|| async {
        let mut s = Scene::new("sqlite::memory:").await;
        let bytes = b"A SMALL FILE THAT GOES ONCE MORE";
        let st = a_file(&s, bytes).await;
        let digest = sha(bytes);
        let n = s.takes_down(&s.a, &s.first, &st, &digest, WINDOWED, 2100);
        let n = n.await.0;
        let told = |s: &Scene| {
            let news = s.b.engine.store_news().expect("the CEG store");
            let again = news.purges_made_again;
            assert!(again.is_none() || !news.is_well());
            again.map(|p| (p.purges, p.unfinished, p.to_ask_for, p.since))
        };
        let looked = async |s: &Scene| {
            let done = s.b.engine.purge_was_looked_at(&n.0).await;
            done.expect("asked")
        };
        assert_eq!(told(&s), None);
        assert!(!looked(&s).await, "there is nothing to look at");
        let mut signals = s.b.engine.store_signals().expect("the CEG store");
        lose_a_purge::damage_the_header(&s.b.engine, &hex::encode(n.0)).await;
        assert!(!s.serves(&s.r, &st, &digest).await, "the first read of it");
        let (purges, unfinished, to_ask_for, since) = told(&s).expect("it is news");
        assert_eq!((purges, unfinished, to_ask_for), (1, 1, 1));
        let mut came = Vec::new();
        while let Ok(signal) = signals.try_recv() {
            came.push(signal);
        }
        assert!(
            came.contains(&Signal::PurgeMadeAgain { notice: n.0 }),
            "{came:?}"
        );
        let node = s.home.as_ref().expect("a file").path().join("node.db");
        let node = format!("sqlite:///{}", node.display());
        day(31);
        for start in [false, true] {
            if start {
                s.b = person("sqlite::memory:").await;
                s.b = person(&node).await;
            }
            s.b.engine.takedown_sweep().await.expect("sweep");
            assert_eq!(told(&s), Some((1, 1, 1, since)), "a new start {start}");
            assert_ne!(s.on_disk("A SMALL FILE THAT GOES"), Some(false));
        }
        assert!(!s.finalizes(&n).await.already_finalized);
        assert_eq!(told(&s), None, "the host asked");
        assert_eq!(s.on_disk("A SMALL FILE THAT GOES"), Some(false));

        lose_a_purge::damage_the_header(&s.b.engine, &hex::encode(n.0)).await;
        s.b.engine.takedown_sweep().await.expect("sweep");
        let (.., since) = told(&s).expect("it is news once more");
        for start in [false, true] {
            if start {
                s.b = person("sqlite::memory:").await;
                s.b = person(&node).await;
            }
            assert_eq!(told(&s), Some((1, 0, 0, since)), "a new start {start}");
        }
        let look = s.b.engine.purges_to_look_at().await.expect("the list");
        assert!(look[0].deleted_again.is_empty(), "it had gone: {look:?}");
        assert!(looked(&s).await);
        for start in [false, true] {
            if start {
                s.b = person("sqlite::memory:").await;
                s.b = person(&node).await;
            }
            assert_eq!(told(&s), None, "{start}");
            let look = s.b.engine.purges_to_look_at().await.expect("the list");
            assert!(look.is_empty(), "{look:?}");
        }
        assert!(!looked(&s).await);
        day(0);
    });
}

/// Three purges whose end was asked for were stopped by the store, and their headers are damaged. They are to be carried out again, and two fail. The sweep answers all the same and does the other one. The news
/// name a failed one and say how many, nobody is given their files meanwhile, and the next sweep does them.
#[cfg(feature = "ceg-under-test")]
#[test]
fn a_purge_that_fails_again_is_in_the_news_and_is_done_by_the_next_sweep() {
    big(|| async {
        let s = Scene::new("sqlite::memory:").await;
        let e = &s.b.engine;
        let ciris_persist::BackendDispatch::Ceg(b) = e.backend() else {
            panic!("the CEG store")
        };
        let small = [
            &b"A SMALL FILE THAT FAILS"[..],
            b"ANOTHER SMALL ONE THAT FAILS",
        ];
        let large = file_of("A LARGE ONE ");
        let mut notices = Vec::new();
        let mut rows = Vec::new();
        for (bytes, at) in [(small[0], 2100), (small[1], 2101), (&large, 2102)] {
            let st = a_file(&s, bytes).await;
            let digest = sha(bytes);
            let done = s.takes_down(&s.a, &s.first, &st, &digest, WINDOWED, at);
            let (n, _) = done.await;
            notices.push(hex::encode(n.0));
            rows.push(st);
        }
        day(31);
        b.for_tests().fails("purge_drop_tombstoned_row");
        b.for_tests().fails("delete_blob");
        for notice in &notices {
            assert!(e.purge_finalize(notice).await.is_err(), "the store fails");
            lose_a_purge::damage_the_header(e, notice).await;
        }
        b.for_tests().works_again();
        let unfinished = || {
            let all = e.store_news().expect("the CEG store").unfinished;
            let of_it = all.into_iter().filter(|u| u.work == "takedown_sweep");
            of_it.map(|u| (u.left, u.first)).collect::<Vec<_>>()
        };
        let finished = async |n: usize| {
            let header = e.federation_directory().purge_execution(&notices[n]).await;
            header.expect("read").expect("held").finalized_at.is_some()
        };
        day(31);
        // only a file whose bytes are in its row needs this
        b.for_tests().fails("purge_drop_tombstoned_row");
        e.takedown_sweep().await.expect("the sweep answers");
        let done = [finished(0).await, finished(1).await, finished(2).await];
        assert_eq!(done, [false, false, true]);
        let news = unfinished();
        assert_eq!(news.len(), 1, "{news:?}");
        let first = news[0].1.as_deref().unwrap_or_default();
        let named = notices[..2].iter().any(|n| first.contains(n));
        assert!(news[0].0 == 2 && named, "{news:?}");
        for n in 0..2 {
            assert!(!s.serves(&s.r, &rows[n], &sha(small[n])).await);
        }
        assert_ne!(s.on_disk("A SMALL FILE THAT FAILS"), Some(false));
        // The record itself is made again, so nothing is lost any more. That it was is told by the purges to look at.
        let lost = e
            .everything_lost()
            .await
            .expect("read")
            .expect("the CEG store");
        assert!(lost.facts.is_empty() && !lost.records_lost, "{lost:?}");
        let look = e.purges_to_look_at().await.expect("the list");
        assert_eq!(look.len(), 3, "{look:?}");
        let id = |n: usize| hex::decode(&notices[n]).expect("hex").try_into().unwrap();
        for (n, can) in [(0, false), (1, false), (2, true)] {
            let looked = e.purge_was_looked_at(&id(n)).await.expect("asked");
            assert_eq!(looked, can, "not while a sweep will still end it");
        }

        b.for_tests().works_again();
        e.takedown_sweep().await.expect("the next sweep");
        assert!(finished(0).await && finished(1).await && unfinished().is_empty());
        assert_eq!(s.on_disk("A SMALL FILE THAT FAILS"), Some(false));
        day(0);
    });
}

/// A damaged header that is made again while the disk is full: it is given, nothing of it is kept, and the row is given to nobody. With room
/// again the next who asks has it kept.
#[cfg(feature = "ceg-under-test")]
#[test]
fn a_damaged_header_is_given_on_a_full_disk() {
    big(|| async {
        let s = Scene::new("sqlite::memory:").await;
        let (e, bytes) = (&s.b.engine, b"A SMALL FILE ON A FULL DISK");
        let ciris_persist::BackendDispatch::Ceg(ceg) = e.backend() else {
            panic!("the new store")
        };
        let st = a_file(&s, bytes).await;
        let digest = sha(bytes);
        let n = s.takes_down(&s.a, &s.first, &st, &digest, WINDOWED, 2100);
        let notice = hex::encode(n.await.0 .0);
        let dir = e.federation_directory();
        let header = async || dir.purge_execution(&notice).await.expect("read");
        let first = header().await.expect("held");
        lose_a_purge::damage_the_header(e, &notice).await;
        let kept = || e.store_news().expect("the news").purges_made_again;
        ceg.for_tests().disk_is_full(true);
        for _ in 0..2 {
            let given = header().await.expect("made again");
            assert_eq!(given.selection_digest, first.selection_digest);
            assert!(!s.serves(&s.r, &st, &digest).await);
            assert_eq!(kept(), None);
        }
        ceg.for_tests().disk_is_full(false);
        header().await.expect("made again");
        assert_eq!(kept().map(|p| p.purges), Some(1));
    });
}

/// The same of a takedown that destroys on receipt: for that one **nobody has to ask again**, since each sweep does until it is closed.
#[cfg(feature = "ceg-under-test")]
#[test]
fn a_takedown_on_receipt_whose_bytes_lie_there_is_closed_by_a_later_sweep() {
    big(|| async {
        let s = Scene::new("sqlite::memory:").await;
        let (e, bytes) = (&s.b.engine, file_of("A FILE THAT GOES AT ONCE "));
        let ciris_persist::BackendDispatch::Ceg(b) = e.backend() else {
            panic!("the CEG store")
        };
        let f = s.posts(&s.c, &s.first, "A NAME", &bytes, 2000).await;
        let n = s.notice(&s.a, &s.first, &f.st, &f.digest, AT_ONCE, 2100);
        let notice = hex::encode(n.await.0);
        let dir = e.federation_directory();
        let finished = async || {
            let header = dir.purge_execution(&notice).await.expect("read");
            header.expect("held").finalized_at.is_some()
        };
        b.for_tests().bytes_stay(true);
        let mut asked = 0;
        for _ in 0..4 {
            let sweep = e.takedown_sweep().await.expect("a sweep");
            asked += sweep.executed.len() + sweep.skipped.len();
            assert!(!finished().await);
            assert_ne!(s.on_disk("A FILE THAT GOES AT ONCE"), Some(false));
            assert!(!s.serves(&s.r, &f.st, &f.digest).await);
        }
        assert_eq!(asked, 4, "each sweep asks");
        b.for_tests().bytes_stay(false);
        e.takedown_sweep().await.expect("a sweep");
        assert!(finished().await);
        assert_eq!(s.on_disk("A FILE THAT GOES AT ONCE"), Some(false));
        let sweep = e.takedown_sweep().await.expect("a sweep");
        assert!(sweep.executed.is_empty() && sweep.skipped.is_empty());
    });
}

/// The disk takes writes and no removal of bytes, when a takedown is carried out: **it is open while its bytes lie there**, however often
/// the host asks for its end, though nobody is given them. It closes after the upkeep has taken them, by the next asking alone, and after a cut
/// between the two.
#[cfg(feature = "ceg-under-test")]
#[test]
fn a_takedown_is_open_while_its_bytes_lie_there() {
    use ciris_persist::maintenance::MaintenanceService as _;
    use ciris_persist::{engine::EngineMaintenance, BackendDispatch};
    big(|| async {
        for end in ["the upkeep", "asked again", "cut before the close"] {
            let s = Scene::new("sqlite::memory:").await;
            let (e, bytes) = (&s.b.engine, file_of("A FILE WHOSE BYTES STAY "));
            let BackendDispatch::Ceg(b) = e.backend() else {
                panic!("the CEG store")
            };
            let st = a_file(&s, &bytes).await;
            let digest = sha(&bytes);
            let n = s.takes_down(&s.a, &s.first, &st, &digest, WINDOWED, 2100);
            let n = n.await.0;
            let notice = hex::encode(n.0);
            let dir = e.federation_directory();
            let finished = async || {
                let header = dir.purge_execution(&notice).await.expect("read");
                header.expect("held").finalized_at.is_some()
            };
            day(31);
            b.for_tests().bytes_stay(true);
            // Its name and its bytes: the delete of each tells of the disk once. The next find both gone for everybody.
            for asked in 0..4 {
                assert_eq!(e.purge_finalize(&notice).await.is_err(), asked < 2);
                assert!(!finished().await, "{end}, {asked}");
                assert_ne!(s.on_disk("A FILE WHOSE BYTES STAY"), Some(false));
                assert!(!s.serves(&s.r, &st, &digest).await);
                assert!(!e.store_news().expect("the news").unfinished.is_empty());
            }
            b.for_tests().bytes_stay(false);
            match end {
                "the upkeep" => {
                    let EngineMaintenance::Ceg(m) = e.maintenance() else {
                        panic!("the CEG store")
                    };
                    m.maintain().await.expect("a tick");
                    assert_eq!(s.on_disk("A FILE WHOSE BYTES STAY"), Some(false));
                    assert!(!finished().await, "nobody has closed it yet");
                }
                "cut before the close" => {
                    b.for_tests().fails("purge_mark_finalized");
                    assert!(e.purge_finalize(&notice).await.is_err());
                    b.for_tests().works_again();
                    assert_eq!(s.on_disk("A FILE WHOSE BYTES STAY"), Some(false));
                    assert!(!finished().await, "cut between the two");
                }
                _ => {}
            }
            assert!(!s.finalizes(&n).await.already_finalized);
            assert!(finished().await, "{end}");
            assert_eq!(s.on_disk("A FILE WHOSE BYTES STAY"), Some(false));
            assert!(e.store_news().expect("the news").unfinished.is_empty());
            day(0);
        }
    });
}

/// `b`'s node is started anew.
#[cfg(feature = "ceg-under-test")]
async fn starts_anew(s: &mut Scene) {
    let node = s.home.as_ref().expect("a file").path().join("node.db");
    s.b = person("sqlite::memory:").await;
    s.b = person(&format!("sqlite:///{}", node.display())).await;
}

/// **The host asks once for the end of a takedown, and the disk refuses the delete.** The store remembers that it was asked, also over a new
/// start, and one sweep with room again closes it. Where the notice was lifted in between it is void, as on SQLite for a notice that was
/// lifted before anything was deleted; the store does not judge that.
#[cfg(feature = "ceg-under-test")]
#[test]
fn a_takedown_left_open_is_closed_by_the_next_sweep() {
    big(|| async {
        let (mut left_open, mut lifted) = (0, 0);
        for all_writes in [false, true] {
            for (start, lift) in [(false, false), (true, false), (false, true), (true, true)] {
                let at = format!("all writes {all_writes}, start {start}, lifted {lift}");
                let mut s = Scene::new("sqlite::memory:").await;
                let bytes = file_of("A FILE ASKED FOR ONCE ");
                let st = a_file(&s, &bytes).await;
                let digest = sha(&bytes);
                let n = s.takes_down(&s.a, &s.first, &st, &digest, WINDOWED, 2100);
                let n = n.await.0;
                let notice = hex::encode(n.0);
                let tests = |s: &Scene| match s.b.engine.backend() {
                    ciris_persist::BackendDispatch::Ceg(b) => b.clone(),
                    _ => panic!("the CEG store"),
                };
                let finished = async |s: &Scene| {
                    let dir = s.b.engine.federation_directory();
                    let header = dir.purge_execution(&notice).await.expect("read");
                    header.expect("held").finalized_at.is_some()
                };
                let noted = async |s: &Scene| {
                    let key = [&b"asked"[..], &n.0].concat();
                    let b = tests(s);
                    let note = b.for_tests().fact("PURGE_NOTICES", &key).await;
                    note.expect("read").is_some()
                };
                day(31);
                let refuse = |s: &Scene, on: bool| match all_writes {
                    true => tests(s).for_tests().disk_is_full(on),
                    false => tests(s).for_tests().bytes_stay(on),
                };
                refuse(&s, true);
                assert!(s.b.engine.purge_finalize(&notice).await.is_err(), "{at}");
                assert!(!finished(&s).await, "{at}");
                assert_ne!(s.on_disk("A FILE ASKED FOR ONCE"), Some(false));
                left_open += 1;
                refuse(&s, false);
                if start {
                    starts_anew(&mut s).await;
                    assert!(noted(&s).await, "{at}: it is remembered");
                }
                if lift {
                    s.reverses(&s.r, &s.first, &n, 2200).await;
                    let done = s.finalizes(&n).await;
                    assert!(done.voided && !done.destroyed(), "{at}: {done:?}");
                    // what was refused as a whole is here still, and is given again
                    let all = s.holds(&digest).await && s.gives(&s.r, &st, "ITS NAME").await;
                    assert!(all || !all_writes, "{at}");
                    lifted += 1;
                } else {
                    s.b.engine.takedown_sweep().await.expect("one sweep");
                    assert_eq!(s.on_disk("A FILE ASKED FOR ONCE"), Some(false), "{at}");
                }
                assert!(finished(&s).await, "{at}");
                assert!(noted(&s).await, "{at}: it stays as long as the header");
                day(0);
            }
        }
        assert_eq!((left_open, lifted), (8, 4));
    });
}

/// **A withdrawal's header says "final" before its bytes are deleted**, on SQLite too. The node ends between the two, or the disk refuses the
/// delete: the bytes are given to nobody, and the next sweep of withdrawals takes them.
#[cfg(feature = "ceg-under-test")]
#[test]
fn a_withdrawal_that_was_cut_before_its_delete_gives_nothing_and_is_done_by_the_sweep() {
    big(|| async {
        let mut met = 0;
        for cut in ["no delete", "refused"] {
            for start in [false, true] {
                let at = format!("{cut}, a new start {start}");
                let mut s = Scene::new("sqlite::memory:").await;
                let bytes = file_of("A FILE TAKEN BACK ");
                let f = s.posts(&s.c, &s.first, "ITS NAME", &bytes, 2000).await;
                assert!(s.serves(&s.r, &f.st, &f.digest).await, "{at}");
                let ciris_persist::BackendDispatch::Ceg(b) = s.b.engine.backend() else {
                    panic!("the CEG store")
                };
                let b = b.clone();
                match cut {
                    "refused" => b.for_tests().bytes_stay(true),
                    _ => b.for_tests().fails("delete_blob"),
                }
                s.takes_back(&s.c, &s.first, &f.st, 2100).await;
                let left = |s: &Scene| {
                    let on_disk = s.on_disk("A FILE TAKEN BACK") != Some(false);
                    let news = s.b.engine.store_news().expect("the CEG store").unfinished;
                    (on_disk, news.len())
                };
                // the sweep that failed tells of itself, and the note of the withdrawal
                let told = if cut == "refused" { 1 } else { 2 };
                assert_eq!(left(&s), (true, told), "{at}: it is not done, and is told");
                met += 1;
                let nobody = async |s: &Scene| {
                    let served = s.serves(&s.r, &f.st, &f.digest).await;
                    assert!(!served && !s.gives(&s.r, &f.st, "ITS NAME").await, "{at}");
                };
                nobody(&s).await;
                b.for_tests().works_again();
                b.for_tests().bytes_stay(false);
                drop(b);
                if start {
                    starts_anew(&mut s).await;
                    nobody(&s).await;
                    // what the store knows for sure an open takes away
                    let expected = if cut == "refused" {
                        (false, 0)
                    } else {
                        (true, 1)
                    };
                    assert_eq!(left(&s), expected, "{at}: also after a new start");
                }
                // as a host does at each start, and it sweeps by itself then
                let keys = s.b.engine.set_local_device_keys(Default::default());
                keys.await.expect("the keys");
                let said = s.b.engine.withdrawal_sweep().await.expect("the sweep");
                assert_eq!((said.settled, said.failed), (1, 0), "{at}: {said:?}");
                assert_eq!(left(&s), (false, 0), "{at}");
                // and nothing is owed any more at a later start
                starts_anew(&mut s).await;
                assert_eq!(left(&s), (false, 0), "{at}");
            }
        }
        assert_eq!(met, 4);
    });
}

/// Two withdrawals were cut before their delete, and one sweep settles one of them, for the statement of the other cannot be read any more. No
/// step of the sweep fails. **The note of the one goes and the other's stays**, and the news name it, also at a new start.
#[cfg(feature = "ceg-under-test")]
#[test]
fn a_sweep_takes_away_the_notes_of_what_it_settled_and_no_other() {
    big(|| async {
        let mut s = Scene::new("sqlite::memory:").await;
        let ciris_persist::BackendDispatch::Ceg(b) = s.b.engine.backend() else {
            panic!("the CEG store")
        };
        let b = b.clone();
        let marks = ["THE FIRST ONE TAKEN BACK", "ANOTHER THAT IS TAKEN BACK"];
        let mut files = vec![];
        for (at, mark) in (2000..).step_by(10).zip(marks) {
            let bytes = file_of(mark);
            files.push(s.posts(&s.c, &s.first, "ITS NAME", &bytes, at).await);
        }
        b.for_tests().fails("delete_blob");
        let mut withdrawals = vec![];
        for (at, f) in (3000..).step_by(10).zip(&files) {
            withdrawals.push(s.takes_back(&s.c, &s.first, &f.st, at).await);
        }
        let notes = async |s: &Scene| {
            let ciris_persist::BackendDispatch::Ceg(b) = s.b.engine.backend() else {
                panic!("the CEG store")
            };
            let all = b.everything().expect("a look");
            // `cut` and a notice's id
            let is_note = |l: &&String| l.starts_with("fact PURGE_NOTICES 637574");
            all.iter().filter(is_note).count()
        };
        let told = |s: &Scene| {
            let news = s.b.engine.store_news().expect("the CEG store").unfinished;
            let of_cuts = news
                .into_iter()
                .find(|u| u.work.contains("not deleted yet"));
            of_cuts.map_or(0, |u| u.left)
        };
        let before = notes(&s).await;
        assert_eq!(before, 2, "each has its note");
        b.for_tests().works_again();
        let hurt = b.for_tests().damage_row(&withdrawals[1].0).await;
        assert!(hurt.expect("damaged") > 0);
        let said = s.b.engine.withdrawal_sweep().await.expect("the sweep");
        // the damaged one is told as a row that could not be read
        assert_eq!((said.settled, said.failed), (1, 1), "{said:?}");
        assert_eq!(
            (notes(&s).await, told(&s)),
            (1, 1),
            "one stays, and is told"
        );
        let on_disk = |s: &Scene| marks.map(|m| s.on_disk(m) != Some(false));
        assert_eq!(on_disk(&s), [false, true]);
        // KNOWN: the name has a tombstone, and the bytes have none before they are deleted. Their withdrawal cannot be read any more, so they are
        // served again until a peer brings it once more. The host is told that it is damaged.
        assert!(s.serves(&s.r, &files[1].st, &files[1].digest).await);
        let damaged = s.b.engine.damaged_statements().await.expect("read");
        assert_eq!(damaged.len(), 1);
        assert!(!s.gives(&s.r, &files[1].st, "ITS NAME").await);
        drop(b);
        starts_anew(&mut s).await;
        assert_eq!((notes(&s).await, told(&s)), (1, 1), "at a new start too");
        day(0);
    });
}

/// A sweep settles a withdrawal and the disk refuses to note it, once. The host hears of it in the news, and by no failure of the sweep, for the
/// bytes are gone. **The next sweep settles the same withdrawal again**, so the note goes and nothing is told any more. Also over a new start.
#[cfg(feature = "ceg-under-test")]
#[test]
fn a_settled_withdrawal_that_could_not_be_noted_is_noted_by_the_next_sweep() {
    big(|| async {
        let mut refused = 0;
        for start in [false, true] {
            let mut s = Scene::new("sqlite::memory:").await;
            let ciris_persist::BackendDispatch::Ceg(b) = s.b.engine.backend() else {
                panic!("the CEG store")
            };
            let b = b.clone();
            let mark = "A FILE THAT IS TAKEN BACK";
            let bytes = file_of(mark);
            let f = s.posts(&s.c, &s.first, "ITS NAME", &bytes, 2000);
            let f = f.await;
            // it is carried out at once, and the note of it stays: the function that takes it away is refused
            b.for_tests().fails("cuts_are_done");
            s.takes_back(&s.c, &s.first, &f.st, 3000).await;
            b.for_tests().works_again();
            let notes = |s: &Scene| {
                let ciris_persist::BackendDispatch::Ceg(b) = s.b.engine.backend() else {
                    panic!("the CEG store")
                };
                let all = b.everything().expect("a look");
                let is_note = |l: &&String| l.starts_with("fact PURGE_NOTICES 637574");
                all.iter().filter(is_note).count()
            };
            let unfinished = |s: &Scene| s.b.engine.store_news().expect("the news").unfinished;
            assert_eq!((notes(&s), s.on_disk(mark)), (1, Some(false)));
            b.for_tests().disk_is_full(true);
            let said = s.b.engine.withdrawal_sweep().await.expect("the sweep");
            assert_eq!((said.settled, said.failed), (1, 0), "{said:?}");
            assert_eq!(notes(&s), 1, "it could not be written");
            let told = unfinished(&s);
            assert!(
                matches!(&told[..], [u] if u.left == 1 && u.work.contains("noting") && u.first.is_some()),
                "{told:?}"
            );
            refused += 1;
            b.for_tests().disk_is_full(false);
            drop(b);
            if start {
                starts_anew(&mut s).await;
                assert_eq!(notes(&s), 1);
                assert!(unfinished(&s).is_empty(), "its bytes are gone");
                let keys = s.b.engine.set_local_device_keys(Default::default());
                keys.await.expect("the keys");
            }
            let said = s.b.engine.withdrawal_sweep().await.expect("the sweep");
            assert_eq!((said.settled, said.failed), (1, 0), "{said:?}");
            assert_eq!(notes(&s), 0, "a new start {start}");
            assert!(unfinished(&s).is_empty());
        }
        assert_eq!(refused, 2);
        day(0);
    });
}

/// **A sweep ends no purge whose end nobody asked for.** The window of a takedown is over and the host has not asked. The author withdraws the
/// file, and the disk refuses the delete. With room again both sweeps run: the bytes go by the withdrawal, and the purge stays as it was until
/// the host asks. SQLite's takedown sweep ends no such purge either (read: `is_unfinished` in `src/ask/takedown.rs`).
#[cfg(feature = "ceg-under-test")]
#[test]
fn a_purge_that_nobody_asked_to_end_is_ended_by_no_sweep() {
    big(|| async {
        let mut refused = 0;
        for all_writes in [false, true] {
            let s = Scene::new("sqlite::memory:").await;
            let e = &s.b.engine;
            let ciris_persist::BackendDispatch::Ceg(b) = e.backend() else {
                panic!("the CEG store")
            };
            let (mark, bytes) = ("WANTED BY TWO ", file_of("WANTED BY TWO "));
            let st = a_file(&s, &bytes).await;
            let digest = sha(&bytes);
            let n = s.takes_down(&s.a, &s.first, &st, &digest, WINDOWED, 2100);
            let n = n.await.0;
            let dir = e.federation_directory();
            let finished = async || {
                let header = dir.purge_execution(&hex::encode(n.0)).await;
                header.expect("read").expect("held").finalized_at.is_some()
            };
            // `asked` and a notice's id
            let is_open = || {
                let all = b.everything().expect("a look");
                all.iter()
                    .any(|l| l.starts_with("fact PURGE_NOTICES 61736b6564"))
            };
            day(31);
            match all_writes {
                true => b.for_tests().fails("delete_blob"),
                false => b.for_tests().bytes_stay(true),
            }
            s.takes_back(&s.c, &s.first, &st, 2200).await;
            assert_ne!(s.on_disk(mark), Some(false), "the disk refused it");
            refused += 1;
            assert!(!is_open() && !finished().await);
            b.for_tests().works_again();
            b.for_tests().bytes_stay(false);
            for _ in 0..2 {
                e.takedown_sweep().await.expect("a sweep");
                e.withdrawal_sweep().await.expect("a sweep");
                assert!(!is_open() && !finished().await, "nobody asked");
            }
            assert_eq!(s.on_disk(mark), Some(false), "gone by the withdrawal");
            assert!(e.store_news().expect("the news").unfinished.is_empty());
            assert!(!s.finalizes(&n).await.already_finalized);
            assert!(finished().await, "the host asked");
            day(0);
        }
        assert_eq!(refused, 2);
    });
}

/// **A purge whose header was damaged is ended by a sweep only if the host had asked for its end and was let.** Four cases, each with a new start
/// behind the damage: it asked, and the disk refused the delete; it never asked; it asked inside the window and was refused; nobody can know,
/// for records of this device were lost. In all of them the file is served by no door meanwhile, and at last the host asks and it is ended.
#[cfg(feature = "ceg-under-test")]
#[test]
fn a_damaged_purge_is_ended_by_a_sweep_only_if_the_host_had_asked() {
    big(|| async {
        let (mut ended, mut waited) = (0, 0);
        for case in ["asked", "never asked", "refused", "records lost"] {
            let mut s = Scene::new("sqlite::memory:").await;
            let (mark, bytes) = ("A FILE UNDER A PURGE ", file_of("A FILE UNDER A PURGE "));
            let st = a_file(&s, &bytes).await;
            let digest = sha(&bytes);
            assert!(s.serves(&s.r, &st, &digest).await && s.gives(&s.r, &st, "ITS NAME").await);
            let n = s.takes_down(&s.a, &s.first, &st, &digest, WINDOWED, 2100);
            let n = n.await.0;
            let notice = hex::encode(n.0);
            let ciris_persist::BackendDispatch::Ceg(b) = s.b.engine.backend() else {
                panic!("the CEG store")
            };
            let b = b.clone();
            let asked = [&b"asked"[..], &n.0].concat();
            let record = async |b: &ciris_persist::store::ceg::CegBackend| {
                let there = b.for_tests().fact("PURGE_NOTICES", &asked).await;
                there.expect("read").is_some()
            };
            if case == "refused" {
                let refused = s.b.engine.purge_finalize(&notice).await;
                assert_eq!(
                    token(&refused.expect_err("inside its window")),
                    "purge_not_settled"
                );
            }
            if matches!(case, "asked" | "records lost") {
                day(31);
                b.for_tests().bytes_stay(true);
                assert!(s.b.engine.purge_finalize(&notice).await.is_err());
                assert!(record(&b).await, "{case}: written before the delete");
            } else {
                assert!(!record(&b).await, "{case}: nothing was begun");
            }
            day(31);
            if case == "records lost" {
                let sw = b.for_tests();
                let lose = sw.delete_fact("PURGE_NOTICES", &asked);
                lose.await.expect("lost");
                std::fs::write(b.for_tests().folder().join("facts-lost"), b"").expect("the word");
            }
            lose_a_purge::damage_the_header(&s.b.engine, &notice).await;
            drop(b);
            starts_anew(&mut s).await;
            let e = &s.b.engine;
            assert_eq!(
                e.store_news().expect("the news").records_lost,
                case == "records lost"
            );
            let withheld = async |s: &Scene| {
                let served = s.serves(&s.r, &st, &digest).await;
                assert!(!served && !s.gives(&s.r, &st, "ITS NAME").await, "{case}");
                assert_ne!(
                    s.offer(&s.r, &digest, bytes.len() as u64).await,
                    "go",
                    "{case}"
                );
                let by = s.b.engine.purge_withheld(&digest).await.expect("asked");
                assert_eq!(by.as_deref(), Some(&*notice), "{case}");
            };
            withheld(&s).await;
            for _ in 0..2 {
                e.takedown_sweep().await.expect("a sweep");
            }
            let finished = async || {
                let header = e.federation_directory().purge_execution(&notice).await;
                header.expect("read").expect("held").finalized_at.is_some()
            };
            let news = || {
                let again = e.store_news().expect("the news").purges_made_again;
                again.map(|p| (p.unfinished, p.to_ask_for))
            };
            if case == "asked" {
                assert!(finished().await);
                assert_eq!((s.on_disk(mark), news()), (Some(false), Some((0, 0))));
                ended += 1;
            } else {
                withheld(&s).await;
                assert!(!finished().await, "{case}");
                assert_eq!(news(), Some((1, 1)), "{case}: the host has to ask");
                let lost = case == "records lost";
                let said =
                    format!("OpenAgain {{ may_have_ended: {lost} }}, AskForItsEnd, {WINDOWED}");
                lose_a_purge::trouble_is(e, &notice, &said).await;
                assert!(
                    lost || s.on_disk(mark) != Some(false),
                    "{case}: nothing went"
                );
                waited += 1;
                assert!(!s.finalizes(&n).await.already_finalized);
                assert!(finished().await && news().is_none(), "{case}");
            }
            assert_eq!(s.on_disk(mark), Some(false), "{case}");
            day(0);
        }
        assert_eq!((ended, waited), (1, 3));
    });
}

/// The host was told that a purge is open again and that it may ask for its end, and says that it has looked. **That ends the telling and nothing
/// else**: the purge is open as any that nobody asked for, its file is held and given to nobody, no sweep ends it, and the host still can.
#[cfg(feature = "ceg-under-test")]
#[test]
fn a_purge_that_is_open_again_can_be_put_away_and_stays_open() {
    big(|| async {
        let mut s = Scene::new("sqlite::memory:").await;
        let (mark, bytes) = ("A FILE PUT AWAY ", file_of("A FILE PUT AWAY "));
        let st = a_file(&s, &bytes).await;
        let digest = sha(&bytes);
        assert!(s.serves(&s.r, &st, &digest).await);
        let n = s.takes_down(&s.a, &s.first, &st, &digest, WINDOWED, 2100);
        let n = n.await.0;
        let notice = hex::encode(n.0);
        lose_a_purge::damage_the_header(&s.b.engine, &notice).await;
        assert!(!s.serves(&s.r, &st, &digest).await, "the first read of it");
        let said = format!("OpenAgain {{ may_have_ended: false }}, AskForItsEnd, {WINDOWED}");
        lose_a_purge::trouble_is(&s.b.engine, &notice, &said).await;
        let news = |s: &Scene| s.b.engine.store_news().expect("the news").purges_made_again;
        assert_eq!(news(&s).map(|p| p.to_ask_for), Some(1));

        let looked = s.b.engine.purge_was_looked_at(&n.0).await;
        assert!(looked.expect("asked"), "the host has looked");
        day(31);
        for start in [false, true] {
            if start {
                starts_anew(&mut s).await;
            }
            let e = &s.b.engine;
            e.takedown_sweep().await.expect("sweep");
            assert_eq!(news(&s), None, "a new start {start}");
            lose_a_purge::trouble_is(e, &notice, "none").await;
            let dir = e.federation_directory();
            let all = dir.list_purge_executions_since(None, 9).await;
            let all = all.expect("the list").into_iter();
            let open: Vec<_> = all.map(|h| (h.notice_id, h.finalized_at)).collect();
            assert_eq!(open, [(notice.clone(), None)], "a new start {start}");
            assert_ne!(s.on_disk(mark), Some(false), "no sweep ends it");
            assert!(s.holds(&digest).await && !s.serves(&s.r, &st, &digest).await);
        }
        let again = s.b.engine.purge_was_looked_at(&n.0).await;
        assert!(!again.expect("asked"), "there is nothing more to put away");
        let done = s.finalizes(&n).await;
        assert!(done.destroyed() && !done.already_finalized, "{done:?}");
        assert_eq!(s.on_disk(mark), Some(false));
        day(0);
    });
}

/// **A takedown is lifted after its end was asked for and the disk refused the removal of bytes.** The words of a file go first, in `src/ask`, and what
/// the store wrote down as gone stays gone: so the file has its bytes and not its name. That is no quiet loss: the row is in the list of
/// those whose words this node wants (`Engine::disclosures_wanted_since`), as where all was deleted before the lift. The statement with its name,
/// put again by the door that took it first, makes all as it was.
#[cfg(feature = "ceg-under-test")]
#[test]
fn a_name_that_went_before_a_lift_is_wanted_and_can_be_given_again() {
    big(|| async {
        for refused in [true, false] {
            let mut s = Scene::new("sqlite::memory:").await;
            let bytes = file_of("A FILE THAT LOST ITS NAME ");
            let f = s.posts(&s.c, &s.first, "ITS OWN NAME", &bytes, 2000).await;
            // a new start gives the node another key in these tests
            let (row, me) = (id(&f.st), s.b.pen.iss.clone());
            let given = async |s: &Scene| {
                let given = s.b.engine.statement_for_peer(&s.r.pen.iss, &row).await;
                given.expect("read").expect("held")
            };
            let wants = async |s: &Scene| {
                let all = s.b.engine.disclosures_wanted_since(&me, None, 1000);
                all.await.expect("the list").0.contains(&row)
            };
            let whole = given(&s).await;
            assert!(s.gives(&s.r, &f.st, "ITS OWN NAME").await && !wants(&s).await);
            let n = s.takes_down(&s.a, &s.first, &f.st, &f.digest, WINDOWED, 2100);
            let n = n.await.0;
            day(31);
            let ciris_persist::BackendDispatch::Ceg(b) = s.b.engine.backend() else {
                panic!("the CEG store")
            };
            b.for_tests().bytes_stay(refused);
            let asked = s.b.engine.purge_finalize(&hex::encode(n.0)).await;
            assert_eq!(asked.is_err(), refused, "{asked:?}");
            b.for_tests().bytes_stay(false);
            s.reverses(&s.r, &s.first, &n, 2200).await;
            starts_anew(&mut s).await;
            s.b.engine.takedown_sweep().await.expect("sweep");

            assert_eq!(s.holds(&f.digest).await, refused);
            assert!(!s.gives(&s.r, &f.st, "ITS OWN NAME").await);
            assert!(wants(&s).await, "refused {refused}: the host is told");
            put(&s.b.engine, &whole, "the row with its name").await;
            let again = s.b.engine.put_file_bytes(&row, &bytes).await;
            again.expect("and its bytes");
            assert!(s.gives(&s.r, &f.st, "ITS OWN NAME").await && !wants(&s).await);
            assert_eq!(given(&s).await, whole, "as before the takedown");
            assert!(s.serves(&s.r, &f.st, &f.digest).await && s.holds(&f.digest).await);
            day(0);
        }
    });
}

/// **A delete does not go on while a row that could say otherwise cannot be read.** The notice was lifted and the ruling is damaged; or the file's own
/// row is, so nobody knows what it had. The host asks for the end and hears which row it is, no sweep ends it, nothing is deleted. A peer offers the row
/// again, and all goes on as if it had never been damaged.
#[cfg(feature = "ceg-under-test")]
#[test]
fn a_purge_does_not_end_while_a_row_that_bears_on_it_is_damaged() {
    big(|| async {
        for lifted in [true, false] {
            let s = Scene::new("sqlite::memory:").await;
            let e = &s.b.engine;
            let ciris_persist::BackendDispatch::Ceg(b) = e.backend() else {
                panic!("the CEG store")
            };
            let (mark, bytes) = (
                "A FILE SOMETHING BEARS ON ",
                file_of("A FILE SOMETHING BEARS ON "),
            );
            let st = a_file(&s, &bytes).await;
            let digest = sha(&bytes);
            let n = s.takes_down(&s.a, &s.first, &st, &digest, WINDOWED, 2100);
            let n = n.await.0;
            let notice = hex::encode(n.0);
            // of the first the ruling is damaged, of the second the file's row; and a ruling on another notice says nothing here
            let other = a_file(&s, &file_of("ANOTHER FILE ")).await;
            let other_digest = sha(&file_of("ANOTHER FILE "));
            let of_another = s.takes_down(&s.a, &s.first, &other, &other_digest, WINDOWED, 2150);
            let of_another = of_another.await.0;
            let foreign = s.reverses(&s.r, &s.first, &of_another, 2160).await;
            assert!(b.for_tests().damage_row(&foreign.0).await.expect("damaged") > 0);
            let damaged = match lifted {
                true => s.reverses(&s.r, &s.first, &n, 2200).await,
                false => id(&st),
            };
            let dir = e.federation_directory();
            let whole = dir.edition2_voices(&damaged).await.expect("held");
            assert!(b.for_tests().damage_row(&damaged.0).await.expect("damaged") > 0);
            day(31);
            for _ in 0..2 {
                let refused = e
                    .purge_finalize(&notice)
                    .await
                    .expect_err("it is held back");
                let Error::PurgeRefused { token, body } = &refused else {
                    panic!("{refused:?}")
                };
                assert_eq!(*token, "takedown_content_unbound");
                // of the file's own row the rule says by itself that it is not here
                let named = if lifted { "damaged" } else { "lacks" };
                assert_eq!(body[named], serde_json::json!([damaged.hex()]), "{body}");
                e.takedown_sweep().await.expect("sweep");
                let header = dir
                    .purge_execution(&notice)
                    .await
                    .expect("read")
                    .expect("held");
                assert!(header.finalized_at.is_none(), "lifted {lifted}");
                assert_ne!(s.on_disk(mark), Some(false), "lifted {lifted}");
            }
            for voice in &whole {
                put(e, voice, "a peer offers it again").await;
            }
            let done = s.finalizes(&n).await;
            assert_eq!(done.voided, lifted, "{done:?}");
            assert_eq!(s.on_disk(mark), Some(lifted));
            assert_eq!(s.serves(&s.r, &st, &digest).await, lifted);
            day(0);
        }
    });
}

/// **Statements are lost and nobody knows which.** The ruling that lifted the takedown is damaged, and the index was made again since, so no list names it.
/// No purge ends and no withdrawal cuts until the host has said that it saw the loss, and that word holds over a new start and for this loss alone.
#[cfg(feature = "ceg-under-test")]
#[test]
fn nothing_is_deleted_before_the_host_has_seen_that_statements_are_lost() {
    big(|| async {
        let mut s = Scene::new("sqlite::memory:").await;
        let (mark, bytes) = (
            "A FILE BEFORE THE LOSS ",
            file_of("A FILE BEFORE THE LOSS "),
        );
        let st = a_file(&s, &bytes).await;
        let digest = sha(&bytes);
        let n = s.takes_down(&s.a, &s.first, &st, &digest, WINDOWED, 2100);
        let n = n.await.0;
        let notice = hex::encode(n.0);
        let withdrawn = "A FILE WITHDRAWN AFTER THE LOSS ";
        let of_c = a_file(&s, &file_of(withdrawn)).await;
        let a_loss = async |s: &mut Scene, row: RowId| {
            let ciris_persist::BackendDispatch::Ceg(b) = s.b.engine.backend() else {
                panic!("the CEG store")
            };
            let folder = b.for_tests().folder().to_owned();
            assert!(b.for_tests().damage_row(&row.0).await.expect("damaged") > 0);
            s.b = person("sqlite::memory:").await;
            std::fs::remove_file(folder.join("index")).expect("the index");
            let node = s.home.as_ref().expect("a file").path().join("node.db");
            s.b = person(&format!("sqlite:///{}", node.display())).await;
            // as a host does: without its device keys a node cuts no withdrawn row
            let keys = s.b.engine.set_local_device_keys(Default::default());
            keys.await.expect("device keys");
            let news = s.b.engine.store_news().expect("the news");
            // the statement is known still, and nobody knows what it was about
            let damaged = s.b.engine.damaged_statements().await.expect("read");
            assert!(damaged.iter().all(|d| d.family.is_none()), "{damaged:?}");
            let ids: Vec<[u8; 32]> = damaged.iter().map(|d| d.statement).collect();
            (news.losses.statements, ids)
        };
        let held_back = async |s: &Scene| {
            let refused = s.b.engine.purge_finalize(&notice).await;
            let Err(Error::PurgeRefused { token, body }) = &refused else {
                panic!("{refused:?}")
            };
            assert_eq!(*token, "takedown_content_unbound");
            assert_eq!(body["damaged"].as_array().map(Vec::len), Some(1), "{body}");
            assert!(body["reason"]
                .as_str()
                .expect("why")
                .contains("lost_statements_were_looked_at"));
            s.b.engine.takedown_sweep().await.expect("sweep");
            assert_ne!(s.on_disk(mark), Some(false));
            let waiting = s.b.engine.store_news().expect("the news").waiting;
            assert!(waiting
                .iter()
                .any(|w| w.read.starts_with("the end of a purge")));
        };
        let ruling = s.reverses(&s.r, &s.first, &n, 2200).await;
        day(31);
        let (losses, damaged) = a_loss(&mut s, ruling).await;
        assert_eq!(damaged.len(), 1);
        held_back(&s).await;
        let seen = async |s: &Scene, losses: usize, damaged: &[[u8; 32]]| {
            let seen = s.b.engine.lost_statements_were_looked_at(losses, damaged);
            seen.await.expect("noted")
        };
        // and no withdrawal cuts: its key may have been evicted by what is lost
        let is_there = |s: &Scene| s.on_disk(withdrawn) != Some(false);
        s.takes_back(&s.c, &s.first, &of_c, 2250).await;
        let swept = s.b.engine.withdrawal_sweep().await.expect("a sweep");
        // the cut, and the damaged row itself
        assert_eq!((swept.settled, swept.failed), (0, 2), "{swept:?}");
        assert!(is_there(&s));
        let waiting = s.b.engine.store_news().expect("the news").waiting;
        assert!(
            waiting.iter().any(|w| w.read.starts_with("the cut of")),
            "{waiting:?}"
        );
        assert!(seen(&s, losses, &damaged).await);
        assert!(!seen(&s, losses, &damaged).await, "it was said before");
        let swept = s.b.engine.withdrawal_sweep().await.expect("a sweep");
        assert_eq!((swept.settled, swept.failed), (1, 0), "{swept:?}");
        assert!(!is_there(&s));

        // one more is lost before the host asks for the end
        let other = s.says(&s.c, &s.first, "SOMETHING ELSE", 2300).await.0;
        let (losses, damaged) = a_loss(&mut s, id(&other)).await;
        assert_eq!(damaged.len(), 2);
        held_back(&s).await;
        assert!(seen(&s, losses, &damaged).await);
        starts_anew(&mut s).await;
        let done = s.finalizes(&n).await;
        assert!(done.destroyed() && !done.voided, "{done:?}");
        assert_eq!(s.on_disk(mark), Some(false));
        day(0);
    });
}

/// **As before, and not even the id of what was lost is left**, for the damage is in the head of its record. Only the number of the losses says it. A host
/// that says a higher number than there is has not seen what comes after.
#[cfg(feature = "ceg-under-test")]
#[test]
fn no_purge_ends_before_the_host_has_seen_a_loss_without_a_name() {
    big(|| async {
        let mut s = Scene::new("sqlite::memory:").await;
        let (mark, bytes) = (
            "A FILE BEFORE A LOSS WITHOUT A NAME ",
            file_of("A FILE BEFORE A LOSS WITHOUT A NAME "),
        );
        let (st, digest) = (a_file(&s, &bytes).await, sha(&bytes));
        let n = s.takes_down(&s.a, &s.first, &st, &digest, WINDOWED, 2100);
        let n = n.await.0;
        let notice = hex::encode(n.0);
        let withdrawn = "A FILE WITHDRAWN AFTER A LOSS WITHOUT A NAME ";
        let of_c = a_file(&s, &file_of(withdrawn)).await;
        day(31);
        let mut before = 0;
        for (words, at) in [("ONE ROW", 2300), ("ANOTHER ROW", 2400)] {
            let lost = s.says(&s.c, &s.first, words, at).await.0;
            let lost = ciris_persist::ask::rows::decode_statement(&lost)
                .expect("decodes")
                .statement_id;
            let ciris_persist::BackendDispatch::Ceg(b) = s.b.engine.backend() else {
                panic!("the CEG store")
            };
            let folder = b.for_tests().folder().to_owned();
            s.b = person("sqlite::memory:").await;
            let mut hurt = 0;
            for file in std::fs::read_dir(&folder).expect("the folder") {
                let file = file.expect("a file").path();
                let name = file.file_name().expect("a name").to_string_lossy();
                if name.starts_with("log-") {
                    let mut all = std::fs::read(&file).expect("read");
                    if let Some(i) = all.windows(32).position(|w| w == lost) {
                        all[i] ^= 1;
                        std::fs::write(&file, all).expect("written");
                        hurt += 1;
                    }
                }
            }
            assert_eq!(hurt, 1);
            std::fs::remove_file(folder.join("index")).expect("the index");
            starts_anew(&mut s).await;
            let news = s.b.engine.store_news().expect("the news");
            let damaged = s.b.engine.damaged_statements().await.expect("read");
            assert!(news.losses.statements > before && damaged.is_empty());
            before = news.losses.statements;

            let refused = s.b.engine.purge_finalize(&notice).await;
            let Err(Error::PurgeRefused { token, body }) = &refused else {
                panic!("{words}: {refused:?}")
            };
            assert_eq!(*token, "takedown_content_unbound");
            assert_eq!(body["damaged"].as_array().map(Vec::len), Some(0), "{body}");
            assert_ne!(s.on_disk(mark), Some(false));
            // a withdrawal cuts nothing either; it came after the first loss
            let keys = s.b.engine.set_local_device_keys(Default::default());
            keys.await.expect("device keys");
            if words == "ONE ROW" {
                s.takes_back(&s.c, &s.first, &of_c, 2350).await;
                let swept = s.b.engine.withdrawal_sweep().await.expect("a sweep");
                assert_eq!((swept.settled, swept.failed), (0, 1), "{swept:?}");
                assert_ne!(s.on_disk(withdrawn), Some(false));
            }
            let seen = s.b.engine.lost_statements_were_looked_at(1_000, &[]);
            assert!(seen.await.expect("noted"), "{words}");
            let swept = s.b.engine.withdrawal_sweep().await.expect("a sweep");
            assert_eq!((swept.settled, swept.failed), (1, 0), "{swept:?}");
            assert_eq!(s.on_disk(withdrawn), Some(false));
        }
        let done = s.finalizes(&n).await;
        assert!(done.destroyed() && !done.voided, "{done:?}");
        assert_eq!(s.on_disk(mark), Some(false));
        day(0);
    });
}

/// The author withdraws a file, and the withdrawal is damaged before a sweep carries it out. The sweep says that it could not read a row, in its answer
/// and in the news. Offered again, it is carried out and nothing more is said.
#[cfg(feature = "ceg-under-test")]
#[test]
fn a_sweep_says_that_a_withdrawal_is_damaged() {
    big(|| async {
        let s = Scene::new("sqlite::memory:").await;
        let e = &s.b.engine;
        let ciris_persist::BackendDispatch::Ceg(b) = e.backend() else {
            panic!("the CEG store")
        };
        let (mark, bytes) = (
            "A FILE THAT IS WITHDRAWN ",
            file_of("A FILE THAT IS WITHDRAWN "),
        );
        let st = a_file(&s, &bytes).await;
        let w = content_withdraw(
            &s.c.pen,
            &Retraction {
                target_statement: &st,
                head: &s.first.head,
                voice: RoomVoice::Public,
                asserted_at_ms: 2200,
            },
        );
        let w = sign(&s.c, &w.expect("a withdrawal")).await;
        // the node stops before the door cuts anything
        b.for_tests().bytes_stay(true);
        let row = put(e, &w, "a withdrawal").await;
        b.for_tests().bytes_stay(false);
        assert_ne!(s.on_disk(mark), Some(false));
        assert!(b.for_tests().damage_row(&row.0).await.expect("damaged") > 0);
        for _ in 0..2 {
            let said = e.withdrawal_sweep().await.expect("a sweep");
            assert_eq!((said.failed, said.settled), (1, 0), "{said:?}");
            let news = e.store_news().expect("the news").unfinished;
            let of_it = news.iter().find(|u| u.work == "withdrawal_sweep");
            let first = of_it.and_then(|u| u.first.clone()).expect("the first");
            assert!(first.contains(&row.hex()), "{first}");
        }
        put(e, &w, "offered again").await;
        let said = e.withdrawal_sweep().await.expect("a sweep");
        assert_eq!((said.failed, said.settled), (0, 1), "{said:?}");
        assert_eq!(s.on_disk(mark), Some(false));
    });
}

/// **The host's newest question counts.** It asked for the end of a members' removal and was let, and the store failed under the delete. Then the
/// members answer otherwise. As long as the host does not ask again that is so for now only: they answer as before, and the sweep ends the
/// purge. Where the host did ask again and was refused, what it was let before counts no more: no sweep ends the purge, and the host has to ask.
/// If the disk does not take that refusal the host hears an error, and the refusal counts all the same, also where the header goes bad
/// just before and cannot be made again on the disk.
#[cfg(feature = "ceg-under-test")]
#[test]
fn the_hosts_newest_question_for_an_end_counts() {
    big(|| async {
        let (mut by_a_sweep, mut by_the_host) = (0, 0);
        for of in 0..7 {
            let (damaged, asks_again, disk_is_full) = (of % 2 == 1, of >= 2, of >= 4);
            let bad_when_asked = of == 6;
            let case = format!("damaged {damaged}, asks again {asks_again}, disk full {disk_is_full}, bad when asked {bad_when_asked}");
            let mut s = Scene::new("sqlite::memory:").await;
            let (mark, bytes) = ("A FILE ANSWERED TWICE ", file_of("A FILE ANSWERED TWICE "));
            let st = a_file(&s, &bytes).await;
            let digest = sha(&bytes);
            let n = reported(&s, &s.c, &st, 2100).await;
            let notice = hex::encode(n.0);
            let finished = async |s: &Scene| {
                let dir = s.b.engine.federation_directory();
                let header = dir.purge_execution(&notice).await.expect("read");
                header.expect("held").finalized_at.is_some()
            };
            day(34);
            let ciris_persist::BackendDispatch::Ceg(b) = s.b.engine.backend() else {
                panic!("the CEG store")
            };
            b.for_tests().fails("delete_blob");
            assert!(s.b.engine.purge_finalize(&notice).await.is_err(), "{case}");
            b.for_tests().works_again();
            if damaged {
                lose_a_purge::damage_the_header(&s.b.engine, &notice).await;
            }

            // a moderator says whether it is kept
            let votes = async |s: &Scene, choice: &str, at: u64| {
                let act = RoomAct {
                    kind: GroupKind::Community,
                    group: &s.first.group,
                    head: &s.first.head,
                    voice: RoomVoice::Public,
                    asserted_at_ms: at,
                };
                let says = moderation_ballot(&s.a.pen, &act, &n.0, choice).expect("a ballot");
                put(&s.b.engine, &sign(&s.a, &says).await, "a moderator's vote").await;
            };
            votes(&s, "for", 2200).await;
            s.b.engine.takedown_sweep().await.expect("sweep");
            assert!(s.serves(&s.r, &st, &digest).await, "{case}: it is kept");
            let to_put_away = async |s: &Scene| {
                let looked = s.b.engine.purge_was_looked_at(&n.0).await;
                looked.expect("asked")
            };
            if damaged {
                let said = "CarriedOutAgain { finished: false }, RunTheTakedownSweep";
                let said = format!("{said}, community_standards");
                lose_a_purge::trouble_is(&s.b.engine, &notice, &said).await;
                assert!(!to_put_away(&s).await, "{case}: a sweep can end it still");
            }
            if disk_is_full {
                if bad_when_asked {
                    lose_a_purge::damage_the_header(&s.b.engine, &notice).await;
                }
                b.for_tests().disk_is_full(true);
                let refused = s.b.engine.purge_finalize(&notice).await;
                b.for_tests().disk_is_full(false);
                assert!(refused.is_err(), "{case}: {refused:?}");
            } else if asks_again {
                assert!(s.finalizes(&n).await.voided, "{case}");
                let news = s.b.engine.store_news().expect("the news").purges_made_again;
                assert_eq!(news.map(|p| p.to_ask_for), damaged.then_some(1), "{case}");
                if damaged {
                    let said = "OpenAgain { may_have_ended: false }, AskForItsEnd";
                    let said = format!("{said}, community_standards");
                    lose_a_purge::trouble_is(&s.b.engine, &notice, &said).await;
                    assert!(to_put_away(&s).await, "{case}");
                }
                assert!(s.b.engine.store_news().expect("the news").is_well());
                assert!(!to_put_away(&s).await, "{case}: nothing is left to say");
            }

            if !disk_is_full {
                starts_anew(&mut s).await;
            }
            votes(&s, "against", 2203).await;
            assert!(!s.serves(&s.r, &st, &digest).await, "{case}: removed again");
            assert!(s.holds(&digest).await && !finished(&s).await, "{case}");
            for _ in 0..2 {
                s.b.engine.takedown_sweep().await.expect("sweep");
            }
            assert_eq!(finished(&s).await, !asks_again, "{case}");
            assert_eq!(s.on_disk(mark), Some(asks_again), "{case}");
            if asks_again {
                let done = s.finalizes(&n).await;
                assert!(
                    done.destroyed() && !done.already_finalized,
                    "{case}: {done:?}"
                );
                assert!(
                    finished(&s).await && s.on_disk(mark) == Some(false),
                    "{case}"
                );
                by_the_host += 1;
            } else {
                by_a_sweep += 1;
            }
            day(0);
        }
        assert_eq!((by_a_sweep, by_the_host), (2, 5));
    });
}

/// Where a damaged header cannot be made again: the notice is not held any more. What is
/// taken down is given to nobody and not taken in again: each door answers with the damage, and not with a "no". The host is told.
#[cfg(feature = "ceg-under-test")]
#[test]
fn a_damaged_header_that_cannot_be_made_again_gives_nothing_away() {
    for small in [false, true] {
        big(move || async move {
            Box::pin(a_header_that_stays_damaged(small)).await;
        });
    }
}

#[cfg(feature = "ceg-under-test")]
async fn a_header_that_stays_damaged(small: bool) {
    use ciris_persist::ask::audience::{may_receive, MayReceive};
    use ciris_persist::store::ceg::{PurgeRemedy, PurgeTrouble};
    let at = format!("small {small}");
    let s = Scene::new("sqlite::memory:").await;
    let e = &s.b.engine;
    let bytes = match small {
        true => b"A SMALL FILE NOBODY IS GIVEN".to_vec(),
        false => file_of("A FILE NOBODY IS GIVEN "),
    };
    let digest = sha(&bytes);
    let st = a_file(&s, &bytes).await;
    let done = s.takes_down(&s.a, &s.first, &st, &digest, WINDOWED, 2100);
    let n = done.await.0;
    let (row, notice) = (id(&st), hex::encode(n.0));
    let (dir, to) = (e.federation_directory(), &s.r.pen.iss);
    // a row that has no bytes in it is given as before: its words and its file are what is taken down
    let gate = async || may_receive(dir.as_ref(), &row, to).await;
    let before = gate().await.expect("the gate");
    assert_eq!(
        matches!(before, MayReceive::Yes),
        !small,
        "{at}: {before:?}"
    );
    lose_a_purge::damage_the_header(e, &notice).await;
    let ciris_persist::BackendDispatch::Ceg(b) = e.backend() else {
        panic!("the CEG store")
    };
    b.for_tests()
        .erase_row(&n.0)
        .await
        .expect("the notice goes");
    let damaged = |said: String| said.contains("purge_execution: a damaged record");
    match gate().await {
        Ok(MayReceive::Yes) => assert!(!small, "{at}"),
        other => assert!(small && damaged(format!("{other:?}")), "{at}: {other:?}"),
    }
    let serve = may_serve(dir.as_ref(), to, &row, &digest).await;
    assert!(damaged(format!("{:?}", serve.expect_err("served"))), "{at}");
    let words = e.fetch_disclosures(to, &row).await;
    assert!(
        damaged(format!("{:?}", words.expect_err("the words"))),
        "{at}"
    );
    let own = e.row_payload_opened(&row).await;
    assert!(damaged(format!("{:?}", own.expect_err("the host"))), "{at}");
    let again = match small {
        true => e
            .put_edition2_statement(&st, None)
            .await
            .map(|_| ())
            .map_err(|e| format!("{e:?}")),
        false => e
            .put_file_bytes(&row, &bytes)
            .await
            .map(|_| ())
            .map_err(|e| format!("{e:?}")),
    };
    assert!(damaged(again.expect_err("taken in again")), "{at}");
    e.takedown_sweep().await.expect("sweep");
    // the host is told: which purge, that no door mends it, and by the store itself which record it is
    let look = e.purges_to_look_at().await.expect("the list");
    let look: Vec<_> = look
        .iter()
        .map(|p| (p.notice, p.trouble, p.remedy))
        .collect();
    let trouble = (PurgeTrouble::HeaderDamaged, PurgeRemedy::NoDoorToday);
    assert_eq!(look, [(n.0, trouble.0, trouble.1)], "{at}");
    let lost = e
        .everything_lost()
        .await
        .expect("read")
        .expect("the CEG store");
    assert_eq!(lost.facts, [("PURGE_NOTICES", n.0.to_vec())], "{at}");
    let news = e.store_news().expect("the CEG store").damaged;
    assert_eq!(news[0].kind, "PURGE_NOTICES", "{at}");
    day(0);
}

/// A takedown that the sweep could not carry out is in the store's news until a sweep goes through. The sweep itself
/// answers `Ok`, and carries out the others.
#[cfg(feature = "ceg-under-test")]
#[test]
fn a_takedown_that_failed_is_in_the_news() {
    big(|| async {
        let s = Scene::new("sqlite::memory:").await;
        let bytes = file_of("A FILE WHOSE TAKEDOWN FAILS ");
        let f = s.posts(&s.c, &s.first, "A NAME", &bytes, 2000).await;
        let n = s
            .notice(&s.a, &s.first, &f.st, &f.digest, AT_ONCE, 2100)
            .await;
        let e = &s.b.engine;
        let ciris_persist::BackendDispatch::Ceg(b) = e.backend() else {
            panic!("the CEG store")
        };
        let unfinished = || {
            let all = e.store_news().expect("the CEG store").unfinished;
            all.into_iter().map(|u| (u.work, u.left, u.first))
        };
        b.for_tests().fails("purge_put_execution");
        let sweep = e.takedown_sweep().await.expect("a sweep");
        let failed = ciris_persist::ask::takedown::SWEEP_FAILED;
        let n = hex::encode(n.0);
        assert_eq!(sweep.skipped, [(n.clone(), failed.to_owned())]);
        let first = format!("{failed}: the notice {n}");
        assert!(unfinished().eq([("takedown_sweep", 1, Some(first))]));
        b.for_tests().works_again();
        let sweep = e.takedown_sweep().await.expect("a sweep");
        assert_eq!(sweep.executed.len(), 1);
        assert_eq!(unfinished().count(), 0);
        assert!(!s.holds(&f.digest).await);
    });
}

/// `r`'s row states `c`'s file: a file row of `r`'s own, or a message with the digest in
/// the clear. It is reported and nobody defends it. `c`'s file stays.
async fn a_report_on_a_row_that_states_a_file(dsn: &str) {
    for a_message in [false, true] {
        let s = Scene::new(dsn).await;
        let bytes = file_of("NOBODY REPORTED ME ");
        let f = s.posts(&s.c, &s.first, "OF C", &bytes, 2000).await;
        let at = format!("sha256:{}", hex::encode(f.digest));
        let st = if a_message {
            let body = Value::Map(vec![(t("text"), t("JUNK"))]);
            let facts = s.first.facts(2001);
            let d = content_row(&s.r.pen, "chat:message:v1", &body, &facts).expect("message");
            let Value::Map(mut p) = cde::decode(&d.draft.payload).expect("payload") else {
                panic!("a map");
            };
            let mut stated = 0;
            for (_, v) in p.iter_mut().filter(|(k, _)| *k == t("body")) {
                stated += 1;
                let Value::Map(mut body) = v.clone() else {
                    panic!("a map")
                };
                body.push((t("digest"), t(&at)));
                *v = sorted_map(body);
            }
            assert_eq!(stated, 1, "it states the file");
            let (pen, p) = (&s.r.pen, sorted_map(p));
            let d = draft_row(&pen.kid, &pen.iss, &pen.iss, "scores", "chat:.", &p);
            sign(&s.r, &d.expect("draft")).await
        } else {
            // With the bytes sent along, as anybody who was given them can.
            s.posts(&s.r, &s.first, "JUNK", &bytes, 2001).await.st
        };
        if a_message {
            put(&s.b.engine, &st, "a message that states a file").await;
        }
        let n = reported(&s, &s.r, &st, 2100).await;
        assert!(s.serves(&s.r, &f.st, &f.digest).await, "{a_message}");
        day(34);
        let done = s.finalizes(&n).await;
        assert!(s.holds(&f.digest).await, "{a_message}: {done:?}");
        assert!(s.serves(&s.r, &f.st, &f.digest).await, "{a_message}");
        assert!(s.gives(&s.r, &f.st, "OF C").await, "{a_message}");
        day(0);
    }
}

/// The members lift a takedown nobody reported anything for (CC 4.5.13): from the second of
/// three voices on the file is given again with its name, and the end of the window destroys
/// nothing. The objections of somebody who is no member of the room lift nothing.
async fn a_takedown_the_members_lift(dsn: &str) {
    let s = Scene::new(dsn).await;
    let bytes = file_of("TAKEN DOWN AND LIFTED ");
    let f = s.posts(&s.c, &s.first, "THE NAME", &bytes, 2000).await;
    let n = s
        .notice(&s.a, &s.first, &f.st, &f.digest, WINDOWED, now())
        .await;
    s.takes_down_held(&n).await;
    let given = async || {
        (
            s.serves(&s.r, &f.st, &f.digest).await,
            s.gives(&s.r, &f.st, "THE NAME").await,
        )
    };
    assert_eq!(given().await, (false, false), "taken down");
    for (p, lifted) in [(&s.m, false), (&s.r, false), (&s.c, true), (&s.b, true)] {
        s.objects(p, &n, false).await;
        assert_eq!(given().await, (lifted, lifted));
    }
    day(34);
    let done = s.finalizes(&n).await;
    assert!(done.voided, "{done:?}");
    assert_eq!((done.blobs_evicted, done.disclosures_cut), (0, 0));
    assert_eq!(given().await, (true, true), "and it stays");
    assert!(s.holds(&f.digest).await);
    day(0);
}

/// Nobody stops a takedown with an objection that names a row nobody has: not the one it is
/// about, while they sit in the room or once they were put out. What is taken down is given to
/// nobody from the first moment. At the end of the window nothing is destroyed while a
/// member's objection cannot be read; one of somebody who has left is not waited for. A basis
/// that destroys on receipt waits for neither.
async fn an_objection_that_waits(dsn: &str) {
    for (basis, left) in [
        (WINDOWED, false),
        (WINDOWED, true),
        (AT_ONCE, false),
        (AT_ONCE, true),
    ] {
        let said = format!("{basis}, left {left}");
        let s = Scene::new(dsn).await;
        let bytes = file_of(&format!("NOBODY STOPS THIS, {said} "));
        let f = s.posts(&s.c, &s.first, "THE NAME", &bytes, 2000).await;
        let n = s
            .notice(&s.a, &s.first, &f.st, &f.digest, basis, now())
            .await;
        if left {
            s.puts_out(&s.c, &[&s.a, &s.r, &s.b]).await;
        }
        s.objects(&s.c, &n, true).await;
        let rep = s.takes_down_held(&n).await;
        assert!(rep.tombstoned, "{said}: {rep:?}");
        assert_eq!(rep.bytes_destroyed, basis == AT_ONCE, "{said}");
        assert!(!s.serves(&s.r, &f.st, &f.digest).await, "{said}");
        assert!(!s.gives(&s.r, &f.st, "THE NAME").await, "{said}");
        if basis == WINDOWED {
            day(34);
            let done = s.b.engine.purge_finalize(&hex::encode(n.0)).await;
            if left {
                assert_eq!(done.expect(&said).blobs_evicted, 1, "{said}");
            } else {
                assert_eq!(token(&done.expect_err(&said)), "takedown_content_unbound");
                assert!(!s.serves(&s.r, &f.st, &f.digest).await, "{said}");
            }
            day(0);
        }
        assert_eq!(s.holds(&f.digest).await, basis == WINDOWED && !left);
    }
}

/// A quarantine is not undone by an objection that names a row nobody has: not by the member it
/// is about, and not by somebody who was put out. The members lift it as they lift a takedown.
async fn a_quarantine_and_objections(dsn: &str) {
    let s = Scene::new(dsn).await;
    let bytes = file_of("OF SOMEBODY IN QUARANTINE ");
    let f = s.posts(&s.c, &s.first, "THE NAME", &bytes, 2000).await;
    let marker = quarantine_withhold(&s.a.pen, &s.act(), &s.c.pen.iss).expect("a marker");
    let marker = s.signs(&s.a, &marker, false).await;
    let held_back = async || {
        let dir = s.b.engine.federation_directory();
        withheld(dir.as_ref(), &id(&f.st)).await.expect("read")
    };
    assert_eq!(held_back().await, Withheld::Withheld(marker));
    s.objects(&s.c, &marker, true).await;
    assert_eq!(held_back().await, Withheld::Withheld(marker), "their own");
    s.objects(&s.m, &marker, true).await;
    s.objects(&s.m, &marker, false).await;
    assert_eq!(
        held_back().await,
        Withheld::Withheld(marker),
        "a stranger's"
    );
    for (p, lifted) in [(&s.r, false), (&s.b, true)] {
        s.objects(p, &marker, false).await;
        let now = held_back().await;
        assert_eq!(now == Withheld::Free, lifted, "{now:?}");
    }
    // Another marker, and an objection of `r`, who is then put out.
    let again = quarantine_withhold(&s.a.pen, &s.act(), &s.b.pen.iss).expect("a marker");
    let again = s.signs(&s.a, &again, false).await;
    let g = s.posts(&s.b, &s.first, "ANOTHER", &bytes, 2001).await;
    s.puts_out(&s.r, &[&s.a, &s.b, &s.c]).await;
    s.objects(&s.r, &again, true).await;
    let dir = s.b.engine.federation_directory();
    let now = withheld(dir.as_ref(), &id(&g.st)).await.expect("read");
    assert_eq!(now, Withheld::Withheld(again), "of somebody who has left");
}

/// A change about the signer of a notice that names a row nobody has: a member's holds the
/// delete up ([`a_delete_that_waited`]), one of somebody without a seat does not.
async fn a_strangers_change_about_the_signer(dsn: &str) {
    let s = Scene::new(dsn).await;
    let bytes = file_of("GONE AT ONCE ");
    let f = s.posts(&s.c, &s.first, "ITS NAME", &bytes, 2000).await;
    let at = now();
    let change = Change {
        kind: GroupKind::Community,
        group: &s.first.group,
        member: &s.a.pen.iss,
        head: &s.first.head,
        further_heads: &[],
        effective_at_ms: at,
        asserted_at_ms: at,
        voice: RoomVoice::Public,
        voice_entries: VoiceEntries::NoneCited,
    };
    let d = counted_removal(&s.m.pen, &change, at, &[], None).expect("a removal");
    s.signs(&s.m, &d, true).await;
    let (_, rep) = s
        .takes_down(&s.a, &s.first, &f.st, &f.digest, AT_ONCE, now())
        .await;
    assert!(rep.bytes_destroyed && !s.holds(&f.digest).await, "{rep:?}");
}

/// Somebody without a seat reports an item at a head of their own, and votes on it with a row
/// that names one nobody has; and somebody who was put out objects in the same way to a
/// moderator's withhold. Neither changes what the item is, or keeps anybody from reading it.
async fn what_stops_no_page(dsn: &str) {
    let s = Scene::new(dsn).await;
    let bytes = file_of("REPORTED, AND STILL READ ");
    let f = s.posts(&s.c, &s.first, "THE NAME", &bytes, 2000).await;
    let item = id(&f.st);
    let flag = |class| Flag {
        after: &[],
        item: &item.0,
        author: &s.c.pen.iss,
        class,
    };
    let d = content_class_flag(&s.b.pen, &s.act(), &flag("reported")).expect("a report");
    let report = s.signs(&s.b, &d, false).await;
    let before = s.shown(&item, &report).await;
    let own = id(&s.m.record).0;
    let act = RoomAct {
        head: &own,
        ..s.act()
    };
    let d = content_class_flag(&s.m.pen, &act, &flag("reported")).expect("a report");
    let theirs = s.signs(&s.m, &d, false).await;
    let d = moderation_ballot(&s.m.pen, &s.act(), &theirs.0, "for").expect("a vote");
    s.signs(&s.m, &d, true).await;
    assert_eq!(s.shown(&item, &report).await, before);
    // The same where their report stands on a step over the founding, which opens nothing and
    // which this room passes over.
    let at = WindowAt {
        cohort_scope: "community",
        group: Some(("community_id", &s.first.group)),
    };
    let step = window_held(&s.m.pen, &at, &s.first.head, now()).expect("a step");
    let step = s.signs(&s.m, &step, false).await;
    let act = RoomAct {
        head: &step.0,
        ..s.act()
    };
    let d = content_class_flag(&s.m.pen, &act, &flag("reported")).expect("a report");
    let theirs = s.signs(&s.m, &d, false).await;
    let d = moderation_ballot(&s.m.pen, &s.act(), &theirs.0, "for").expect("a vote");
    s.signs(&s.m, &d, true).await;
    assert_eq!(s.shown(&item, &report).await, before);
    // Somebody whose key is the key of two rooms and of nothing else posts the same bytes.
    let z = person(dsn).await;
    for st in world::records_for_two_rooms(&z).await {
        put(&s.b.engine, &st, "a room key's record").await;
    }
    let again = s.posts(&z, &s.second, "ANOTHER NAME", &bytes, 2100).await;
    assert_eq!(again.digest, f.digest);
    assert!(s.serves(&s.r, &f.st, &f.digest).await, "still given");
    let d = content_class_flag(&s.a.pen, &s.act(), &flag("infohazard")).expect("a withhold");
    let withhold = s.signs(&s.a, &d, false).await;
    s.puts_out(&s.c, &[&s.a, &s.r, &s.b]).await;
    let before = s.shown(&item, &report).await;
    assert!(matches!(&before.0, PageItem::Held { flags, .. } if flags.len() == 1));
    s.objects(&s.c, &withhold, true).await;
    assert_eq!(s.shown(&item, &report).await, before);
}

/// A moderator withholds an item at a head of the room that this node has, and the change before
/// it is not here yet. The head is the room's all the same: the page is not told that nothing
/// is withheld, it waits for that change.
async fn a_withhold_over_a_missing_change(dsn: &str) {
    let s = Scene::new(dsn).await;
    let bytes = file_of("WITHHELD LATER ");
    let f = s.posts(&s.c, &s.first, "THE NAME", &bytes, 2000).await;
    let item = id(&f.st);
    let change = |head: &[u8; 32], member: &Person| {
        let change = Change {
            kind: GroupKind::Community,
            group: &s.first.group,
            member: &member.pen.iss,
            head,
            further_heads: &[],
            effective_at_ms: 3000,
            asserted_at_ms: 3000,
            voice: RoomVoice::Public,
            voice_entries: VoiceEntries::NoneCited,
        };
        counted_removal(&s.a.pen, &change, 3000, &[], None).expect("a removal")
    };
    let missing = sign(&s.a, &change(&s.first.head, &s.r)).await;
    let missing = id(&missing);
    let head = s.signs(&s.a, &change(&missing.0, &s.b), false).await;
    let act = RoomAct {
        head: &head.0,
        ..s.act()
    };
    let flag = Flag {
        after: &[],
        item: &item.0,
        author: &s.c.pen.iss,
        class: "infohazard",
    };
    let d = content_class_flag(&s.a.pen, &act, &flag).expect("a withhold");
    s.signs(&s.a, &d, false).await;
    let dir = s.b.engine.federation_directory();
    let gid = group_id32(&s.first.group).expect("room");
    let at = i64::try_from(now()).expect("ms");
    let page = items_view(dir.as_ref(), &gid, &[item], &s.r.pen.iss, at).await;
    let rows = vec![missing];
    assert_eq!(page.expect("the page")[0].1, PageItem::Undecided { rows });
}

/// The holder who took a file down was put out, and no row says that the notice was made
/// before: it is not in force any more, and the file is given again. A member's receipt for
/// the notice may keep it in force. Where that receipt is over two acts the Kernel cannot read
/// it: the file is not given, and nothing is destroyed on the notice, until it can.
async fn a_receipt_over_two_acts(dsn: &str) {
    let s = Scene::new(dsn).await;
    let bytes = file_of("KEPT BACK BY A RECEIPT ");
    let f = s.posts(&s.c, &s.first, "THE NAME", &bytes, 2000).await;
    let (n, _) = s
        .takes_down(&s.a, &s.first, &f.st, &f.digest, WINDOWED, now())
        .await;
    assert!(!s.serves(&s.r, &f.st, &f.digest).await);
    s.puts_out(&s.a, &[&s.r, &s.b, &s.c]).await;
    assert!(s.serves(&s.r, &f.st, &f.digest).await, "it has lapsed");
    let mut acts = [n.0, s.first.head]
        .map(|a| ciris_verify_core::edition2::row_ref(&a))
        .to_vec();
    acts.sort_by_key(cde::encode);
    let dimension = "act:ack:v1";
    let refs = sorted_map(vec![(
        t("also"),
        sorted_map(vec![(t("ack"), Value::Array(acts))]),
    )]);
    let members = sorted_map(vec![
        (t("author"), t(&s.r.pen.iss)),
        (t("dimension"), t(dimension)),
        (t("asserted_at"), Value::Uint(now())),
        (t("cohort_scope"), t("community")),
        (t("community_id"), t(&s.first.group)),
        (t("refs"), refs),
    ]);
    let family = family_of_dimension(dimension).expect("a family");
    let me = &s.r.pen;
    let d = draft_row(&me.kid, &me.iss, &me.iss, "scores", &family, &members);
    let receipt = s.signs(&s.r, &d.expect("a receipt"), false).await;
    assert!(!s.serves(&s.r, &f.st, &f.digest).await, "it may stand");
    assert!(!s.gives(&s.r, &f.st, "THE NAME").await);
    let dir = s.b.engine.federation_directory();
    let gid = group_id32(&s.first.group).expect("room");
    let named = rows_left_out(dir.as_ref(), &gid).await.expect("the room");
    assert!(named.iter().any(|l| l.row == receipt && l.lacks.is_empty()));
    day(34);
    let done = s.b.engine.purge_finalize(&hex::encode(n.0)).await;
    let refused = format!("{:?}", done.expect_err("not destroyed"));
    assert!(refused.contains(&format!("{receipt:?}")), "{refused}");
    assert!(s.holds(&f.digest).await);
    day(0);
}

/// Run on a big stack: a debug build's scene does not fit a test thread's.
fn big<F, Fut>(f: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    let _one = ONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(64 << 20)
                .build()
                .expect("runtime")
                .block_on(f());
        })
        .expect("thread")
        .join()
        .expect("the test body");
}

macro_rules! both {
    ($($sqlite:ident, $postgres:ident, $body:path;)*) => {$(
        #[test]
        fn $sqlite() {
            big(|| async { Box::pin($body("sqlite::memory:")).await });
        }

        #[cfg(feature = "postgres")]
        #[test]
        fn $postgres() {
            big(|| async {
                let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                    eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                    return;
                };
                Box::pin($body(&dsn)).await;
                fresh_pg::drop_pg(&base, &name).await;
            });
        }
    )*};
}

both! {
    a_takedown_takes_a_messages_words_sqlite,
    a_takedown_takes_a_messages_words_postgres, a_message;
    a_takedown_takes_a_files_name_sqlite,
    a_takedown_takes_a_files_name_postgres, a_files_name;
    a_takedown_reaches_no_other_room_sqlite,
    a_takedown_reaches_no_other_room_postgres, two_rooms;
    a_takedown_takes_every_row_of_the_file_sqlite,
    a_takedown_takes_every_row_of_the_file_postgres, twice_in_a_room;
    a_takedown_leaves_the_words_a_row_merely_states_sqlite,
    a_takedown_leaves_the_words_a_row_merely_states_postgres, a_stated_digest;
    a_report_takes_the_row_it_names_sqlite,
    a_report_takes_the_row_it_names_postgres, a_report;
    a_notice_that_was_received_is_waited_for_sqlite,
    a_notice_that_was_received_is_waited_for_postgres, a_notice_that_was_received;
    a_lifted_takedown_reads_the_same_everywhere_sqlite,
    a_lifted_takedown_reads_the_same_everywhere_postgres, a_lifted_takedown_of_a_reported_item;
    a_report_taken_back_later_is_lifted_sqlite,
    a_report_taken_back_later_is_lifted_postgres, a_report_taken_back_later;
    a_withhold_taken_back_later_is_lifted_sqlite,
    a_withhold_taken_back_later_is_lifted_postgres, a_withhold_taken_back_later;
    a_report_takes_no_file_a_row_merely_states_sqlite,
    a_report_takes_no_file_a_row_merely_states_postgres,
    a_report_on_a_row_that_states_a_file;
    a_place_on_record_keeps_no_bytes_sqlite,
    a_place_on_record_keeps_no_bytes_postgres, a_piece_on_record;
    a_withdrawal_that_waits_stops_no_takedown_sqlite,
    a_withdrawal_that_waits_stops_no_takedown_postgres, a_withdrawal_that_waits;
    a_delete_that_waited_is_made_good_sqlite,
    a_delete_that_waited_is_made_good_postgres, a_delete_that_waited;
    a_large_file_is_reported_kept_sqlite,
    a_large_file_is_reported_kept_postgres, a_large_file_is_reported_kept;
    a_small_file_taken_down_on_the_own_screen_sqlite,
    a_small_file_taken_down_on_the_own_screen_postgres, a_small_file_on_the_own_screen;
    a_takedown_takes_a_large_file_sqlite,
    a_takedown_takes_a_large_file_postgres, a_large_file;
    a_takedown_of_an_earlier_version_sqlite,
    a_takedown_of_an_earlier_version_postgres, an_earlier_mark;
    a_takedown_the_members_lift_gives_the_file_again_sqlite,
    a_takedown_the_members_lift_gives_the_file_again_postgres, a_takedown_the_members_lift;
    an_objection_that_waits_stops_no_takedown_sqlite,
    an_objection_that_waits_stops_no_takedown_postgres, an_objection_that_waits;
    a_quarantine_is_lifted_by_the_members_alone_sqlite,
    a_quarantine_is_lifted_by_the_members_alone_postgres, a_quarantine_and_objections;
    a_strangers_change_about_the_signer_holds_up_no_delete_sqlite,
    a_strangers_change_about_the_signer_holds_up_no_delete_postgres,
    a_strangers_change_about_the_signer;
    a_row_that_waits_stops_no_page_sqlite,
    a_row_that_waits_stops_no_page_postgres, what_stops_no_page;
    a_withhold_over_a_missing_change_is_waited_for_sqlite,
    a_withhold_over_a_missing_change_is_waited_for_postgres, a_withhold_over_a_missing_change;
    a_receipt_the_kernel_cannot_read_ends_no_takedown_sqlite,
    a_receipt_the_kernel_cannot_read_ends_no_takedown_postgres, a_receipt_over_two_acts;
}

/// **A reporter took the report back, and that cannot be read** when the end of the 30 days is asked. It is an error, and the bytes stay. When the
/// statement is offered again the end is as if nothing had been: the report is void. (For a takedown that was reversed: `a_purge_does_not_end_while_...`.)
#[cfg(feature = "ceg-under-test")]
#[test]
fn a_report_does_not_end_while_the_reporters_word_is_damaged() {
    big(|| async {
        let s = Scene::new("sqlite::memory:").await;
        let e = &s.b.engine;
        let bytes = file_of("A FILE THAT STAYS ");
        let f = s.posts(&s.c, &s.first, "ITS NAME", &bytes, 2000).await;
        let act = reported(&s, &s.c, &f.st, 2100).await;
        let dir = e.federation_directory();
        let report = dir.edition2_voices(&act).await.expect("held");
        let back = s.takes_back(&s.b, &s.first, &report[0], 2200).await;
        let answer = dir.edition2_voices(&back).await.expect("held").remove(0);
        day(34);
        let ciris_persist::BackendDispatch::Ceg(b) = e.backend() else {
            panic!("the switch is on");
        };
        let hurt = b.for_tests().damage_row(&back.0).await;
        assert_eq!(hurt.expect("damaged"), 1);
        for _ in 0..2 {
            let end = e.purge_finalize(&hex::encode(act.0)).await;
            let refused = end.expect_err("it is held back");
            assert_eq!(token(&refused), "takedown_content_unbound", "{refused:?}");
            assert!(s.holds(&f.digest).await);
        }
        put(e, &answer, "the answer again").await;
        let done = s.finalizes(&act).await;
        assert!(done.voided && !done.destroyed(), "{done:?}");
        assert!(s.serves(&s.r, &f.st, &f.digest).await);
        assert!(s.gives(&s.r, &f.st, "ITS NAME").await);
        day(0);
    });
}
