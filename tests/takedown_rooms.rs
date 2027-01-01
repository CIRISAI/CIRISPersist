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
        let m = mark.as_bytes();
        Some(
            std::fs::read_dir(home.path())
                .expect("the store's directory")
                .flatten()
                .any(|e| std::fs::read(e.path()).is_ok_and(|b| b.windows(m.len()).any(|w| w == m))),
        )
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
    async fn reverses(&self, by: &Person, r: &Room, n: &RowId, at: u64) {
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
        put(&self.b.engine, &sign(by, &d).await, "a reversal").await;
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
        #[cfg(feature = "postgres")]
        if let Some(b) = e.postgres_backend() {
            let has = ciris_persist::ask::blobs::has(b.as_ref(), &[*digest]).await;
            return has.expect("read")[0];
        }
        panic!("no backend")
    }

    async fn takes_back(&self, by: &Person, r: &Room, st: &[u8], at: u64) {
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
        put(&self.b.engine, &sign(by, &w).await, "a withdrawal").await;
        self.b.engine.withdrawal_sweep().await.expect("sweep");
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
    for (_, v) in p.iter_mut().filter(|(k, _)| *k == t("body")) {
        let Value::Map(body) = v else {
            panic!("the body is a map");
        };
        for (_, x) in body.iter_mut() {
            if let Value::Array(a) = x {
                a.push(Value::Bytes(digest.to_vec()));
                a.sort_by_key(|v| v.as_bytes().map(<[u8]>::to_vec));
            }
        }
    }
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
            for (_, v) in p.iter_mut().filter(|(k, _)| *k == t("body")) {
                let Value::Map(mut body) = v.clone() else {
                    panic!("a map")
                };
                body.push((t("digest"), t(&at)));
                *v = sorted_map(body);
            }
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
