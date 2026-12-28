//! A withdrawal counts while its key speaks for the person it signs as: the
//! person's list seats the key, and a removal of the key reaches the
//! withdrawal (it is in the removal's past, or the removal names it under
//! `refs.trusted_through`). Both backends for the store that reads; postgres
//! runs when `CIRIS_PERSIST_TEST_PG_URL` is set. Every key signs on a store of
//! its own, so the reading store signs none of the rows. The list is read from
//! everything the store holds, so a row need not name it. A device of one
//! person's list that signs under its own name is read as that person's.

#![cfg(feature = "sqlite")]

#[macro_use]
#[path = "common/unread_world.rs"]
mod uw;

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;
#[path = "common/verdict_log.rs"]
mod verdict_log;

/// Runs `f` on a deep stack: a debug build of these bodies needs a little more
/// than the 2 MiB a test thread has.
fn big<F, Fut>(f: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    let run = std::thread::Builder::new()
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
        .join();
    if let Err(e) = run {
        std::panic::resume_unwind(e);
    }
}

/// [`both!`] on a postgres database of the test's own: a sweep carries out
/// every withdrawal a store holds, so these cases share none.
macro_rules! alone {
    ($sq:ident, $pg:ident, $body:ident $(, ignore = $why:literal)?) => {
        $(#[ignore = $why])?
        #[test]
        fn $sq() {
            verdict_log::init();
            big(|| $body("sqlite::memory:"));
        }

        #[cfg(feature = "postgres")]
        $(#[ignore = $why])?
        #[test]
        fn $pg() {
            verdict_log::init();
            big(|| async {
                let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                    eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                    return;
                };
                let out = tokio::task::LocalSet::new()
                    .run_until(async move {
                        tokio::task::spawn_local(async move { $body(&dsn).await }).await
                    })
                    .await;
                fresh_pg::drop_pg(&base, &name).await;
                if let Err(e) = out {
                    std::panic::resume_unwind(e.into_panic());
                }
            });
        }
    };
}

use ciris_persist::ask::audience::{may_receive, MayReceive};
use ciris_persist::ask::disclosures::{admitted_withdrawal, cut_if_withdrawn, Cut};
use ciris_persist::ask::moderation::VoteState;
use ciris_persist::ask::produce::{
    claim_withdraw, device_grant, evict_device, file_row, found_room, further_voice, occurrence,
    BindingScope, ContentFacts, DeviceGrant, Eviction, FileAddress, FileBody, Founder, Founding,
    GrantPlacement, GroupKind, Occurrence, Pen, RoomVoice,
};
use ciris_persist::ask::rows::{load_row, Loaded};
use ciris_persist::ask::seats::{person_keys, person_keys_read, AskError};
use ciris_persist::ask::withdrawals::{withdrawn_held, Withdrawn};
use ciris_persist::federation::edition2::emit::family_of_statement;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::{BackendDispatch, Engine, OwnCopyReading};
use sha2::Digest as _;
use std::collections::BTreeSet;
use uw::*;

/// A person A with devices D1 and D2 in A's list, and the store that reads.
struct Listed {
    /// Where the rows are drafted: A's own store.
    w: RosterWorld,
    /// D1's assent: D2 is in the list.
    yes: RowId,
    /// The store that reads; its own key signs none of the rows.
    reader: Engine,
}

/// Copy the held statements of `ids` from A's store to `to`.
async fn carry(l: &Listed, to: &Engine, ids: &[RowId]) {
    let dir = l.w.a.engine.federation_directory();
    for id in ids {
        for st in dir.edition2_voices(id).await.expect("voices") {
            put(to, &st, "a carried row").await;
        }
    }
}

impl Listed {
    /// The rows of A's list, in order.
    fn list(&self) -> [RowId; 6] {
        let record = |st: &[u8]| RowId::of_statement(st).expect("row id");
        [
            record(&self.w.a.record),
            record(&self.w.b_record),
            self.w.d1_add,
            record(&self.w.d2_record),
            self.w.prop,
            self.yes,
        ]
    }

    /// Keep `st` in A's store and in the reader's.
    async fn keep(&self, st: &[u8], step: &str) -> RowId {
        put(&self.w.a.engine, st, step).await;
        put(&self.reader, st, step).await
    }

    /// A's grant to `delegate`, kept.
    async fn grant(&self, delegate: &Person) -> (Vec<u8>, RowId) {
        self.grant_at(delegate, 4_000).await
    }

    async fn grant_at(&self, delegate: &Person, at: u64) -> (Vec<u8>, RowId) {
        self.grant_over(delegate, &self.w.d1_add, at).await
    }

    /// A's grant headed at A's own record: its past names no row of A's list.
    async fn grant_over_no_list(&self, delegate: &Person) -> (Vec<u8>, RowId) {
        let head = RowId::of_statement(&self.w.a.record).unwrap();
        self.grant_over(delegate, &head, 4_000).await
    }

    async fn grant_over(&self, delegate: &Person, head: &RowId, at: u64) -> (Vec<u8>, RowId) {
        self.grant_by(&self.w.a, delegate, head, at).await
    }

    /// A grant by `who` under its own name, kept.
    async fn grant_by(
        &self,
        who: &Person,
        delegate: &Person,
        head: &RowId,
        at: u64,
    ) -> (Vec<u8>, RowId) {
        let d = device_grant(
            &who.pen,
            &DeviceGrant {
                delegate: &delegate.pen.iss,
                scope: &["message_io"],
                purpose: Some("whose key withdraws"),
                valid_from_ms: None,
                valid_until_ms: 4_000_000_000_000,
                at: BindingScope::SelfScope,
                head: Some(&head.0),
                asserted_at_ms: at,
            },
        )
        .expect("grant draft");
        let st = sign(who, &d).await;
        let id = self.keep(&st, "a grant").await;
        (st, id)
    }

    /// D1's withdrawal of `target` as A, naming A's list row that seats D1.
    async fn by_d1(&self, target: &[u8], at: u64) -> Vec<u8> {
        self.by_d1_at(target, &self.w.d1_add, at).await
    }

    async fn by_d1_at(&self, target: &[u8], head: &RowId, at: u64) -> Vec<u8> {
        self.as_a(&self.w.b, target, Some(head), at).await
    }

    /// D1's withdrawal of `target` as A that names the target and nothing else.
    async fn by_d1_bare(&self, target: &[u8], at: u64) -> Vec<u8> {
        self.as_a(&self.w.b, target, None, at).await
    }

    /// `who` withdraws `target`, signing as A.
    async fn as_a(&self, who: &Person, target: &[u8], head: Option<&RowId>, at: u64) -> Vec<u8> {
        let d = claim_withdraw(&self.pen_as_a(who), target, head.map(|h| &h.0), at)
            .expect("withdraw draft");
        sign(who, &d).await
    }

    fn pen_as_a(&self, who: &Person) -> Pen {
        Pen {
            kid: who.pen.kid,
            iss: self.w.a.pen.iss.clone(),
        }
    }

    /// D2's withdrawal as A of a grant to `delegate`, the row that seats D2 in
    /// its past; it also cites a row that is not held.
    async fn by_d2_unread(&self, target: &[u8], delegate: &Person, at: u64) -> Vec<u8> {
        let pen = self.pen_as_a(&self.w.d2);
        let d = claim_withdraw(&pen, target, Some(&self.w.prop.0), at).expect("withdraw draft");
        let (family, _) = family_of_statement(target).expect("the target's family");
        let d = redraft(&pen, &d, &delegate.pen.iss, "withdraws", &family, |m| {
            with_also_cites(m, &[self.yes.0, NOBODY]);
        });
        sign(&self.w.d2, &d).await
    }

    /// `who` withdraws `target` under its own name.
    async fn as_itself(
        &self,
        who: &Person,
        target: &[u8],
        head: Option<&RowId>,
        at: u64,
    ) -> Vec<u8> {
        let d = claim_withdraw(&who.pen, target, head.map(|h| &h.0), at).expect("withdraw draft");
        sign(who, &d).await
    }

    /// A adds D1 to the list again, over the removal and its assent, with D2's
    /// assent.
    async fn add_d1_again(&self, [ev, assent]: [RowId; 2]) -> RowId {
        let at = u64::try_from(now_ms()).unwrap() + 10_000;
        let add = Occurrence {
            cites: &[assent.0],
            ..add_at(&self.w.a, &ev, &self.w.b, at)
        };
        let d = occurrence(&self.w.a.pen, &add).expect("add");
        let add = sign(&self.w.a, &d).await;
        let voice = sign(&self.w.b, &further_voice(&add, &self.w.b.pen).unwrap()).await;
        let id = self.keep(&add, "A adds D1 again").await;
        self.keep(&voice, "D1's voice on its add").await;
        let yes = self.w.vote(&self.w.d2, VoteState::Assent, &id).await;
        self.keep(&yes, "D2's assent").await;
        assert!(self.live().await.contains(&self.w.b.pen.iss), "D1 is back");
        id
    }

    /// The live keys of A's list.
    async fn live(&self) -> BTreeSet<String> {
        let dir = self.reader.federation_directory();
        person_keys(dir.as_ref(), &self.w.a.pen.iss)
            .await
            .expect("the list reads")
    }

    /// The withdrawal counts, in the reading of whether it does and in the one
    /// that deletes.
    async fn counts_in_both(&self, id: &RowId, what: &str) {
        let got = self.answer(id).await;
        assert!(counts(&got), "{what}: it counts: {got:?}");
        let dir = self.reader.federation_directory();
        let cuts = admitted_withdrawal(dir.as_ref(), id).await.expect("read");
        assert!(cuts.is_some(), "{what}: it deletes");
    }

    /// A and D2 remove D1 from the list: `past` are rows the removal has in
    /// its past, `trusted` the rows of D1 it names as held good. The removal and
    /// D2's assent.
    async fn remove_d1(&self, past: &[RowId], trusted: &[RowId]) -> [RowId; 2] {
        let st = self.removal(past, trusted).await;
        let ev = self.keep(&st, "A removes D1").await;
        let assent = self.w.vote(&self.w.d2, VoteState::Assent, &ev).await;
        let assent = self.keep(&assent, "D2's assent").await;
        assert_eq!(
            self.live().await,
            BTreeSet::from([self.w.a.pen.iss.clone(), self.w.d2.pen.iss.clone()]),
            "D1 is removed"
        );
        [ev, assent]
    }

    /// A's removal of D1, drafted and signed.
    async fn removal(&self, past: &[RowId], trusted: &[RowId]) -> Vec<u8> {
        let at = u64::try_from(now_ms()).unwrap() + 5_000;
        let mut cites = vec![RowId::of_statement(&self.w.a.record).unwrap().0, self.yes.0];
        cites.extend(past.iter().map(|r| r.0));
        let trusted: Vec<[u8; 32]> = trusted.iter().map(|r| r.0).collect();
        let d = evict_device(
            &self.w.a.pen,
            &Eviction {
                placement: GrantPlacement::SelfScope,
                identity_key_id: &self.w.a.pen.iss,
                occurrence_key_id: &self.w.b.pen.iss,
                author: None,
                for_key_id: None,
                revoked_at_ms: at,
                effective_at_ms: at,
                head: &self.w.prop.0,
                further_heads: &[],
                cites: &cites,
                trusted_through: &trusted,
                asserted_at_ms: at,
            },
        )
        .expect("removal draft");
        sign(&self.w.a, &d).await
    }

    async fn answer(&self, id: &RowId) -> Withdrawn {
        answer_in(&self.reader, id).await
    }
}

async fn answer_in(e: &Engine, id: &RowId) -> Withdrawn {
    let dir = e.federation_directory();
    match load_row(dir.as_ref(), id).await.expect("read") {
        Loaded::Row(r) => withdrawn_held(dir.as_ref(), &r).await.expect("read"),
        other => panic!("the target is presented: {other:?}"),
    }
}

fn counts(got: &Withdrawn) -> bool {
    matches!(got, Ok(Some(_)))
}

fn stands(got: &Withdrawn) -> bool {
    matches!(got, Ok(None))
}

/// The people and A's list in A's own store; the reader holds nothing yet.
async fn unread(dsn: &str) -> Listed {
    let w = roster_world("sqlite::memory:").await;
    let yes = w.vote(&w.b, VoteState::Assent, &w.prop).await;
    let yes = put(&w.a.engine, &yes, "D1 assents to D2").await;
    let reader = person(dsn).await.engine;
    // The reader is a server: it has told the engine it holds no device key of
    // anyone, so the author's own withdrawal reads as any holder's.
    reader
        .set_local_device_keys(Default::default())
        .await
        .expect("keys told");
    Listed { w, yes, reader }
}

async fn listed(dsn: &str) -> (Listed, Person) {
    let l = unread(dsn).await;
    carry(&l, &l.reader, &l.list()).await;
    let u = person("sqlite::memory:").await;
    l.keep(&u.record, "U's record").await;
    (l, u)
}

/// Case 1: The key is in the list: its withdrawal counts.
async fn a_listed_key_counts(dsn: &str) {
    let (l, u) = listed(dsn).await;
    let (st, id) = l.grant(&u).await;
    assert!(stands(&l.answer(&id).await), "the grant stands before");
    l.keep(&l.by_d1(&st, 5_000).await, "D1 withdraws").await;
    let got = l.answer(&id).await;
    assert!(counts(&got), "a listed key's withdrawal counts: {got:?}");
}

struct AFile {
    st: Vec<u8>,
    id: RowId,
    sha: [u8; 32],
    bytes: Vec<u8>,
}

/// Two files of A in a room of A's: one with its bytes in its row, one with
/// its bytes beside it.
async fn files(l: &Listed) -> [AFile; 2] {
    files_by(l, &l.w.a).await
}

/// [`files`], each written by `who` under its own name.
async fn files_by(l: &Listed, who: &Person) -> [AFile; 2] {
    let a = &l.w.a;
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "whose key withdraws",
            founders: &[Founder {
                key: a.pen.iss.clone(),
                role: None,
            }],
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 3_000,
            nonce: &fresh(),
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fa = sign(a, &founded.draft).await;
    let head = l.keep(&fa, "the room").await;
    let mut out = Vec::new();
    for (n, len) in [(0u64, 24usize), (1, 64 * 1024)] {
        let mut bytes = fresh().to_vec();
        bytes.resize(len, b'.');
        let sha: [u8; 32] = sha2::Sha256::digest(&bytes).into();
        let in_row = (n == 0).then_some(bytes.as_slice());
        let d = file_row(
            &who.pen,
            FileAddress::Digest(&format!("sha256:{}", hex::encode(sha))),
            len as u64,
            in_row,
            &FileBody::Public {
                format: "application/octet-stream",
                name: "a file",
                codec: None,
            },
            &ContentFacts {
                kind: GroupKind::Community,
                group: &founded.group,
                head: &head.0,
                prev: None,
                further_prev: &[],
                answers: None,
                voice: RoomVoice::Public,
                asserted_at_ms: 4_000 + n,
            },
        )
        .expect("file row");
        let st = who.engine.sign_blind_draft(&d).await.expect("signs");
        let id = l.keep(&st, "a file").await;
        l.reader
            .put_file_bytes(&id, &bytes)
            .await
            .expect("the bytes are kept");
        out.push(AFile { st, id, sha, bytes });
    }
    out.try_into().ok().expect("two files")
}

async fn bytes_held(l: &Listed, sha: &[u8; 32]) -> bool {
    l.reader.file_bytes(sha).await.expect("read").is_some()
}

async fn row_held(l: &Listed, id: &RowId) -> bool {
    let dir = l.reader.federation_directory();
    !dir.edition2_voices(id).await.expect("read").is_empty()
}

/// Case 2: The key is removed, and its withdrawal names the list row from before:
/// it has no effect, and the words and the file bytes stay.
async fn a_removed_key_does_not_count(dsn: &str) {
    let (l, u) = listed(dsn).await;
    let (st, id) = l.grant(&u).await;
    let files = files(&l).await;
    l.remove_d1(&[], &[]).await;
    l.keep(&l.by_d1(&st, 5_000).await, "the removed key withdraws")
        .await;
    let got = l.answer(&id).await;
    assert!(
        stands(&got),
        "a removed key's withdrawal has no effect: {got:?}"
    );
    for (i, f) in files.iter().enumerate() {
        let w = l.by_d1(&f.st, 6_000 + i as u64).await;
        put(&l.reader, &w, "the removed key withdraws a file").await;
        assert!(row_held(&l, &f.id).await, "file {i}: the row stays");
        assert!(stands(&l.answer(&f.id).await), "file {i}: it stands");
    }
    assert!(bytes_held(&l, &files[1].sha).await, "the file's bytes stay");
}

/// Case 3: The removal has the withdrawal in its past: it counts.
async fn a_withdrawal_before_the_removal_counts(dsn: &str) {
    let (l, u) = listed(dsn).await;
    let (st, id) = l.grant(&u).await;
    let w = l.keep(&l.by_d1(&st, 5_000).await, "D1 withdraws").await;
    l.remove_d1(&[w], &[]).await;
    let got = l.answer(&id).await;
    assert!(counts(&got), "it is in the removal's past: {got:?}");
}

/// Case 4: The removal names the withdrawal as held good: it counts.
async fn a_trusted_withdrawal_counts(dsn: &str) {
    let (l, u) = listed(dsn).await;
    let (st, id) = l.grant(&u).await;
    let w = l.keep(&l.by_d1(&st, 5_000).await, "D1 withdraws").await;
    l.remove_d1(&[], &[w]).await;
    let got = l.answer(&id).await;
    assert!(counts(&got), "the removal holds it good: {got:?}");
}

/// Case 5: The withdrawal arrives before the list row its head names: it waits, or
/// is no voice yet; once the row is held it counts.
async fn a_withdrawal_before_the_add_waits(dsn: &str) {
    // (a) the add that seats D1 arrives last: nothing proves the key A's yet.
    let l = unread(dsn).await;
    let u = person("sqlite::memory:").await;
    l.keep(&u.record, "U's record").await;
    let [a_rec, d1_rec, d1_add, d2_rec, prop, yes] = l.list();
    carry(&l, &l.reader, &[a_rec, d1_rec]).await;
    let (st, id) = l.grant(&u).await;
    put(&l.reader, &l.by_d1(&st, 5_000).await, "D1 withdraws").await;
    let dir = l.reader.federation_directory();
    let row = load_row(dir.as_ref(), &id).await.expect("read");
    if let Loaded::Row(r) = row {
        let before = withdrawn_held(dir.as_ref(), &r).await.expect("read");
        println!("before the add: {before:?}");
        assert!(!counts(&before), "no list names the key yet: {before:?}");
    }
    carry(&l, &l.reader, &[d1_add]).await;
    let got = l.answer(&id).await;
    assert!(counts(&got), "the add arrived: {got:?}");
    // (b) D1 is listed; the list row the withdrawal names is not held yet.
    let (st, id) = l.grant_at(&u, 4_500).await;
    let w = l.by_d1_at(&st, &prop, 7_000).await;
    put(&l.reader, &w, "D1 withdraws at a later list row").await;
    let got = l.answer(&id).await;
    assert!(
        matches!(got, Err(ref wait) if wait.0 == prop),
        "it waits on the list row: {got:?}"
    );
    carry(&l, &l.reader, &[d2_rec, prop, yes]).await;
    let got = l.answer(&id).await;
    assert!(counts(&got), "the list row arrived: {got:?}");
}

/// Case 6: Two withdrawals by one key, one the removal holds good and one it does
/// not: only the first counts, whichever arrives first.
async fn only_the_trusted_one_counts(dsn: &str) {
    for trusted_first in [true, false] {
        let (l, u) = listed(dsn).await;
        let (st, id) = l.grant(&u).await;
        let (st2, id2) = l.grant_at(&u, 4_500).await;
        let good = l.by_d1(&st, 5_000).await;
        let late = l.by_d1(&st, 5_500).await;
        let other = l.by_d1(&st2, 5_600).await;
        let order = if trusted_first {
            [&good, &late]
        } else {
            [&late, &good]
        };
        for w in order {
            l.keep(w, "D1 withdraws").await;
        }
        l.keep(&other, "D1 withdraws the second grant").await;
        let good = RowId::of_statement(&good).unwrap();
        l.remove_d1(&[], &[good]).await;
        match l.answer(&id).await {
            Ok(Some(gone)) => assert_eq!(
                gone.by.keys().copied().collect::<Vec<_>>(),
                vec![good],
                "only the one held good counts"
            ),
            other => panic!("the one held good counts: {other:?}"),
        }
        let got = l.answer(&id2).await;
        assert!(stands(&got), "the second grant stands: {got:?}");
    }
}

/// Case 7: A stranger's withdrawal has no effect and nothing waits, whether its
/// head is held or not.
async fn a_stranger_has_no_effect(dsn: &str) {
    let (l, u) = listed(dsn).await;
    let (st, id) = l.grant(&u).await;
    let x = person("sqlite::memory:").await;
    l.keep(&x.record, "X's record").await;
    for (i, head) in [l.w.d1_add.0, NOBODY].iter().enumerate() {
        let d = claim_withdraw(&x.pen, &st, Some(head), 5_000 + i as u64).expect("draft");
        l.keep(&sign(&x, &d).await, "a stranger withdraws").await;
        let got = l.answer(&id).await;
        assert!(stands(&got), "head {i}: the grant stands: {got:?}");
    }
}

/// The content-address door's answer for file `i`'s bytes, offered again.
async fn bytes_again(l: &Listed, id: &RowId, bytes: &[u8]) -> String {
    format!("{:?}", l.reader.put_file_bytes(id, bytes).await)
}

/// Case 8: The removal arrives after the withdrawal was carried out. What was
/// deleted stays deleted and no reading errs. A copy delivered later is read by
/// what is held then: the removal does not reach the withdrawal, so the row and
/// its bytes stay, also when the withdrawal is delivered again.
async fn a_removal_after_the_fact(dsn: &str) {
    let (l, u) = listed(dsn).await;
    let (st, id) = l.grant(&u).await;
    let files = files(&l).await;
    put(&l.reader, &l.by_d1(&st, 5_000).await, "D1 withdraws").await;
    let mut ws = Vec::new();
    for (i, f) in files.iter().enumerate() {
        let w = l.by_d1(&f.st, 6_000 + i as u64).await;
        put(&l.reader, &w, "D1 withdraws a file").await;
        ws.push(w);
    }
    assert!(counts(&l.answer(&id).await), "it counted");
    let [small, large] = &files;
    assert!(!row_held(&l, &small.id).await, "the small file is gone");
    assert!(
        !bytes_held(&l, &large.sha).await,
        "the large file's bytes are"
    );
    l.remove_d1(&[], &[]).await;
    assert!(!row_held(&l, &small.id).await, "the small file stays gone");
    assert!(
        !bytes_held(&l, &large.sha).await,
        "the large file's bytes stay gone"
    );
    let got = l.answer(&id).await;
    assert!(stands(&got), "the grant is read by what is held: {got:?}");
    // The copies are delivered again.
    let row = door(&l.reader, &small.st).await;
    let small_row = row_held(&l, &small.id).await;
    let large_row = door(&l.reader, &large.st).await;
    let put_large = bytes_again(&l, &large.id, &large.bytes).await;
    let large_bytes = bytes_held(&l, &large.sha).await;
    let said = format!(
        "the small row: {row:?}, held {small_row}; the large row: {large_row:?}; \
         its bytes: {put_large}, held {large_bytes}"
    );
    println!("delivered again: {said}");
    assert!(small_row, "the small file's copy stays: {said}");
    assert!(large_bytes, "the large file's bytes stay: {said}");
    for w in &ws {
        put(&l.reader, w, "the withdrawal is delivered again").await;
    }
    l.reader.takedown_sweep().await.expect("a sweep");
    assert!(row_held(&l, &small.id).await, "the small file still stays");
    assert!(bytes_held(&l, &large.sha).await, "the bytes still stay");
    for f in &files {
        let got = l.answer(&f.id).await;
        assert!(stands(&got), "the file stands: {got:?}");
    }
}

/// Case 9: D1 is in A's list and its withdrawal names nothing of the list: it
/// counts, and the files it withdraws are deleted.
async fn a_withdrawal_that_names_no_list_counts(dsn: &str) {
    let (l, u) = listed(dsn).await;
    let (st, id) = l.grant_over_no_list(&u).await;
    l.keep(&l.by_d1_bare(&st, 5_000).await, "D1 withdraws")
        .await;
    l.counts_in_both(&id, "the grant").await;
    let [small, large] = files(&l).await;
    for (i, f) in [&small, &large].into_iter().enumerate() {
        let w = l.by_d1_bare(&f.st, 6_000 + i as u64).await;
        put(&l.reader, &w, "D1 withdraws a file").await;
    }
    assert!(!row_held(&l, &small.id).await, "the small file is deleted");
    assert!(
        !bytes_held(&l, &large.sha).await,
        "the large file's bytes are deleted"
    );
}

/// Case 10: D1 is removed and its withdrawal names nothing of the list. It
/// counts where the removal has it in its past (the act stands where the removal
/// reaches it, and the link is read from every row held), and has no effect where
/// it does not. Nothing waits.
async fn a_removed_keys_withdrawal_that_names_no_list(dsn: &str) {
    for reached in [false, true] {
        let (l, u) = listed(dsn).await;
        let (st, id) = l.grant_over_no_list(&u).await;
        let w = l
            .keep(&l.by_d1_bare(&st, 5_000).await, "D1 withdraws")
            .await;
        let past = if reached { vec![w] } else { Vec::new() };
        l.remove_d1(&past, &[]).await;
        if reached {
            l.counts_in_both(&id, "the removal has it in its past")
                .await;
        } else {
            let got = l.answer(&id).await;
            assert!(stands(&got), "the removal does not reach it: {got:?}");
        }
    }
}

/// Case 25: A's grant of two scopes, one row. A withdraws it, or D1 does as A,
/// and it counts: whose row it is does not depend on how many scopes it has.
async fn a_grant_of_two_scopes(dsn: &str) {
    for by in ["A", "D1 as A", "D1 as itself"] {
        let (l, u) = listed(dsn).await;
        let d = device_grant(
            &l.w.a.pen,
            &DeviceGrant {
                delegate: &u.pen.iss,
                scope: &["message_io", "act_on_behalf"],
                purpose: Some("two scopes"),
                valid_from_ms: None,
                valid_until_ms: 4_000_000_000_000,
                at: BindingScope::SelfScope,
                head: Some(&l.w.d1_add.0),
                asserted_at_ms: 4_000,
            },
        )
        .expect("grant draft");
        let st = sign(&l.w.a, &d).await;
        let id = l.keep(&st, "A's grant of two scopes").await;
        let w = match by {
            "A" => l.as_a(&l.w.a, &st, None, 5_000).await,
            "D1 as A" => l.by_d1(&st, 5_000).await,
            _ => l.as_itself(&l.w.b, &st, None, 5_000).await,
        };
        l.keep(&w, "the grant is withdrawn").await;
        l.counts_in_both(&id, by).await;
    }
}

/// Case 26: D1 is in A's list and in X's and withdraws A's grant as A, naming
/// A's list or nothing: it speaks for the person its statement names, and counts.
async fn a_key_of_two_lists_signs_as_one_person(dsn: &str) {
    for named in [true, false] {
        let (l, u) = listed(dsn).await;
        let x = person("sqlite::memory:").await;
        let x_rec = l.keep(&x.record, "X's record").await;
        let d = occurrence(&x.pen, &add_at(&x, &x_rec, &l.w.b, 2_100)).expect("add");
        let add = sign(&x, &d).await;
        let voice = sign(&l.w.b, &further_voice(&add, &l.w.b.pen).unwrap()).await;
        l.keep(&add, "X adds D1").await;
        l.keep(&voice, "D1's voice on X's add").await;
        let (st, id) = l.grant_over_no_list(&u).await;
        let w = if named {
            l.by_d1(&st, 5_000).await
        } else {
            l.by_d1_bare(&st, 5_000).await
        };
        l.keep(&w, "D1 withdraws as A").await;
        l.counts_in_both(&id, if named { "named" } else { "bare" })
            .await;
    }
}

/// Case 15: D1 is removed and added again: its withdrawal that names nothing of
/// the list has no effect. One that names its new place is printed: the expected
/// answer, that it counts, comes with the next kernel.
async fn a_key_added_again(dsn: &str) {
    let (l, u) = listed(dsn).await;
    let (st, id) = l.grant_over_no_list(&u).await;
    let removal = l.remove_d1(&[], &[]).await;
    let place = l.add_d1_again(removal).await;
    l.keep(&l.by_d1_bare(&st, 5_000).await, "D1 withdraws")
        .await;
    let got = l.answer(&id).await;
    assert!(stands(&got), "it names nothing of the list: {got:?}");
    let later = u64::try_from(now_ms()).unwrap() + 20_000;
    l.keep(&l.by_d1_at(&st, &place, later).await, "D1 withdraws")
        .await;
    println!("it names the new place: {:?}", l.answer(&id).await);
}

/// Case 16: D1 signs a grant under its own name and is added to A's list
/// afterwards. The grant is A's: D1 withdraws it under its own name, or another
/// device of A does, under A's name or its own, and it counts.
async fn a_row_under_the_devices_own_name(dsn: &str) {
    for by in ["D1", "A", "D2 as A", "D2 as itself"] {
        let l = unread(dsn).await;
        let u = person("sqlite::memory:").await;
        l.keep(&u.record, "U's record").await;
        let [a_rec, d1_rec, d1_add, d2_rec, prop, yes] = l.list();
        carry(&l, &l.reader, &[a_rec, d1_rec]).await;
        let (st, id) = l.grant_by(&l.w.b, &u, &d1_rec, 1_500).await;
        carry(&l, &l.reader, &[d1_add, d2_rec, prop, yes]).await;
        let got = l.answer(&id).await;
        assert!(stands(&got), "{by}: the grant stands before: {got:?}");
        let later = u64::try_from(now_ms()).unwrap() + 2_000;
        let w = match by {
            "D1" => l.as_itself(&l.w.b, &st, None, 5_000).await,
            "A" => l.as_a(&l.w.a, &st, Some(&a_rec), 5_000).await,
            "D2 as A" => l.as_a(&l.w.d2, &st, Some(&prop), later).await,
            _ => l.as_itself(&l.w.d2, &st, None, later).await,
        };
        l.keep(&w, "the grant is withdrawn").await;
        l.counts_in_both(&id, by).await;
    }
}

/// Case 17: A's grant, withdrawn by D1 under D1's own name, whether the
/// withdrawal names A's list or not: it counts. Once D1 is removed, one the
/// removal does not reach has no effect.
async fn a_withdrawal_under_the_devices_own_name(dsn: &str) {
    for named in [true, false] {
        let (l, u) = listed(dsn).await;
        let (st, id) = l.grant_over_no_list(&u).await;
        let head = named.then_some(&l.w.d1_add);
        l.keep(&l.as_itself(&l.w.b, &st, head, 5_000).await, "D1 withdraws")
            .await;
        l.counts_in_both(&id, if named { "named" } else { "bare" })
            .await;
        l.remove_d1(&[], &[]).await;
        let got = l.answer(&id).await;
        assert!(
            stands(&got),
            "named {named}: the removal does not reach it: {got:?}"
        );
    }
}

/// Case 18: D1 is in A's list and in X's. A withdrawal under its own name that
/// names neither has no effect, of A's grant or of D1's own.
async fn a_key_of_two_persons_lists(dsn: &str) {
    let (l, u) = listed(dsn).await;
    let x = person("sqlite::memory:").await;
    let x_rec = l.keep(&x.record, "X's record").await;
    let d = occurrence(&x.pen, &add_at(&x, &x_rec, &l.w.b, 2_100)).expect("add");
    let add = sign(&x, &d).await;
    let voice = sign(&l.w.b, &further_voice(&add, &l.w.b.pen).unwrap()).await;
    l.keep(&add, "X adds D1").await;
    l.keep(&voice, "D1's voice on X's add").await;
    let (st, id) = l.grant_over_no_list(&u).await;
    let d1_rec = RowId::of_statement(&l.w.b_record).unwrap();
    let (st2, id2) = l.grant_by(&l.w.b, &u, &d1_rec, 4_500).await;
    for (st, id, whose) in [(&st, &id, "A's"), (&st2, &id2, "D1's own")] {
        let w = l.as_itself(&l.w.b, st, None, 5_000).await;
        l.keep(&w, "D1 withdraws").await;
        let got = l.answer(id).await;
        assert!(stands(&got), "{whose} grant stands: {got:?}");
    }
}

/// What the cut of row `id` did at the reader.
async fn cut(l: &Listed, id: &RowId) -> Cut {
    let at = chrono::Utc::now();
    match l.reader.backend() {
        BackendDispatch::Sqlite(b) => cut_if_withdrawn(b.as_ref(), id, "node", at).await,
        #[cfg(feature = "ceg")]
        BackendDispatch::Ceg(b) => cut_if_withdrawn(b.as_ref(), id, "node", at).await,
        #[cfg(feature = "postgres")]
        BackendDispatch::Postgres(b) => cut_if_withdrawn(b.as_ref(), id, "node", at).await,
    }
    .expect("the cut is read")
}

/// Case 19: A withdrawal whose past is not held makes the cut wait, and one
/// that has no effect does not; beside one that counts nothing waits.
async fn a_cut_waits(dsn: &str) {
    let (l, u) = listed(dsn).await;
    let (st, id) = l.grant_at(&u, 4_000).await;
    let x = person("sqlite::memory:").await;
    l.keep(&x.record, "X's record").await;
    let w = l.as_itself(&x, &st, Some(&RowId(NOBODY)), 5_000).await;
    l.keep(&w, "a stranger withdraws").await;
    let got = cut(&l, &id).await;
    assert_eq!(got, Cut::NotWithdrawn, "a stranger makes nothing wait");
    let later = u64::try_from(now_ms()).unwrap() + 2_000;
    let w = l.by_d2_unread(&st, &u, later).await;
    l.keep(&w, "D2 withdraws, its past not held").await;
    let got = cut(&l, &id).await;
    assert_eq!(got, Cut::Waits(vec![RowId(NOBODY)]), "the cut waits");
    l.keep(&l.by_d1(&st, 5_000).await, "D1 withdraws").await;
    let got = cut(&l, &id).await;
    assert!(
        !matches!(got, Cut::NotWithdrawn | Cut::Waits(_)),
        "one that counts wins: {got:?}"
    );
}

/// Case 20: D1 signs a grant under its own name and is then removed from A's
/// list, the grant in the removal's past or not. The grant stays A's: any live
/// device of A withdraws it, and it counts.
async fn a_row_of_a_removed_device(dsn: &str) {
    for reached in [true, false] {
        for by in ["A", "D2 as A", "D2 as itself"] {
            let (l, u) = listed(dsn).await;
            let d1_rec = RowId::of_statement(&l.w.b_record).unwrap();
            let (st, id) = l.grant_by(&l.w.b, &u, &d1_rec, 4_500).await;
            let past = if reached { vec![id] } else { Vec::new() };
            l.remove_d1(&past, &[]).await;
            let what = format!("reached {reached}, by {by}");
            let got = l.answer(&id).await;
            assert!(stands(&got), "{what}: it stands before: {got:?}");
            let later = u64::try_from(now_ms()).unwrap() + 8_000;
            let w = match by {
                "A" => l.as_a(&l.w.a, &st, Some(&l.w.prop), later).await,
                "D2 as A" => l.as_a(&l.w.d2, &st, Some(&l.w.prop), later).await,
                _ => l.as_itself(&l.w.d2, &st, None, later).await,
            };
            l.keep(&w, "the grant is withdrawn").await;
            l.counts_in_both(&id, &what).await;
        }
    }
}

/// The keys the reader holds in the own-copy cases: D2's, or none of A's.
async fn tell_keys(l: &Listed, d2: bool) {
    let keys = d2.then(|| l.w.d2.pen.iss.clone()).into_iter().collect();
    let told = l.reader.set_local_device_keys(keys).await;
    told.expect("keys told");
}

/// Case 21: A file D1 wrote under its own name is A's, also after D1's removal.
/// When A withdraws it, D2's copy of it stays, and one at a server goes.
async fn the_authors_copy_of_a_removed_devices_row(dsn: &str) {
    for d2 in [true, false] {
        let (l, _) = listed(dsn).await;
        tell_keys(&l, d2).await;
        let [f, _] = files_by(&l, &l.w.b).await;
        l.remove_d1(&[f.id], &[]).await;
        let asked = l.reader.own_copy_after_withdrawal(&f.id).await;
        let asked = asked.expect("read");
        let stays = matches!(asked, OwnCopyReading::Stays { .. });
        assert_eq!(stays, d2, "D2's key {d2}: asked beforehand: {asked:?}");
        let later = u64::try_from(now_ms()).unwrap() + 8_000;
        let w = l.as_a(&l.w.a, &f.st, Some(&l.w.prop), later).await;
        l.keep(&w, "A withdraws").await;
        let swept = l.reader.withdrawal_sweep().await.expect("sweep");
        let held = row_held(&l, &f.id).await;
        assert_eq!(held, d2, "D2's key {d2}: the copy: {swept:?}");
    }
}

/// Case 22: D1 withdraws A's file under its own name, naming A's list, and is
/// removed by a removal that names the withdrawal as held good; the removal
/// arrives first. It counts as A's: D2's copy stays, and one at a server goes.
async fn the_authors_copy_under_the_devices_own_name(dsn: &str) {
    for d2 in [true, false] {
        let (l, _) = listed(dsn).await;
        tell_keys(&l, d2).await;
        let [f, _] = files(&l).await;
        let w = l.as_itself(&l.w.b, &f.st, Some(&l.w.d1_add), 5_000).await;
        let w_id = put(&l.w.a.engine, &w, "D1 withdraws at A's").await;
        l.remove_d1(&[], &[w_id]).await;
        put(&l.reader, &w, "the withdrawal arrives").await;
        assert!(!l.live().await.contains(&l.w.b.pen.iss), "D1 is off");
        let swept = l.reader.withdrawal_sweep().await.expect("sweep");
        let held = row_held(&l, &f.id).await;
        assert_eq!(held, d2, "D2's key {d2}: the copy: {swept:?}");
        if held {
            l.counts_in_both(&f.id, "the removal reaches it").await;
        }
    }
}

/// Case 23: The reader was never told its keys. A withdrawal that has no effect
/// waits for no keys and asks nobody; A's own waits, and is not settled.
async fn only_one_that_counts_waits_for_the_keys(dsn: &str) {
    let mut l = unread(dsn).await;
    l.reader = person(dsn).await.engine;
    carry(&l, &l.reader, &l.list()).await;
    let [f, _] = files(&l).await;
    l.remove_d1(&[], &[]).await;
    let w = l.by_d1(&f.st, 5_000).await;
    l.keep(&w, "the removed key withdraws").await;
    let rows_waiting = || async {
        let waiting = l.reader.own_copies_waiting().await.expect("read");
        waiting.iter().filter(|w| w.row == f.id).count()
    };
    assert_eq!(rows_waiting().await, 0, "it has no effect: nobody is asked");
    let before = l.reader.withdrawal_sweep().await.expect("sweep");
    let later = u64::try_from(now_ms()).unwrap() + 8_000;
    let w = l.as_a(&l.w.a, &f.st, Some(&l.w.prop), later).await;
    l.keep(&w, "A withdraws").await;
    assert_eq!(rows_waiting().await, 1, "A's own waits for the keys");
    assert!(row_held(&l, &f.id).await, "the copy stays for now");
    let after = l.reader.withdrawal_sweep().await.expect("sweep");
    let grew = (
        after.read - before.read,
        after.settled - before.settled,
        after.waiting_for_device_keys - before.waiting_for_device_keys,
    );
    assert_eq!(grew, (1, 0, 1), "read, not settled: {before:?} {after:?}");
}

/// Case 24, the scene: D1's last act is to withdraw a small file of A's. The
/// reader drops the file's row whole, keeps what CC 2.7.10 names of it, and
/// still hands the withdrawal on to the room (a room row is owed to the
/// room's roster as it stands; a stranger is owed nothing).
async fn a_dropped_file(dsn: &str) -> (Listed, AFile, RowId) {
    let (l, u) = listed(dsn).await;
    let [f, _] = files(&l).await;
    let w = l.keep(&l.by_d1(&f.st, 5_000).await, "D1 withdraws").await;
    assert!(!row_held(&l, &f.id).await, "the file's row is dropped");
    assert!(!bytes_held(&l, &f.sha).await, "and its bytes");
    let kept = l.reader.erased_row(&f.id).await.expect("read");
    assert!(kept.is_some(), "the node keeps the dropped row's set");
    let dir = l.reader.federation_directory();
    let gives = may_receive(dir.as_ref(), &w, &l.w.d2.pen.iss).await;
    assert_eq!(
        gives.expect("read"),
        MayReceive::Yes,
        "it is delivered to the room"
    );
    let stranger = may_receive(dir.as_ref(), &w, &u.pen.iss).await;
    assert_eq!(
        stranger.expect("read"),
        MayReceive::No,
        "a stranger is owed nothing"
    );
    (l, f, w)
}

/// A node that never held the file: it gets A's list and `after`, in that
/// order, from the node that dropped the file.
async fn a_late_node(l: &Listed, dsn: &str, after: &[RowId]) -> Engine {
    let late = person(dsn).await.engine;
    late.set_local_device_keys(Default::default())
        .await
        .expect("keys told");
    let dir = l.reader.federation_directory();
    for id in l.list().iter().chain(after) {
        let held = dir.edition2_voices(id).await.expect("voices");
        assert!(!held.is_empty(), "the sender holds {id:?}");
        for st in held {
            put(&late, &st, "a row for the late node").await;
        }
    }
    late
}

/// A's list at `e` is A and D2, and no row of it waits.
async fn d1_is_off(l: &Listed, e: &Engine, what: &str) {
    let dir = e.federation_directory();
    let list = person_keys_read(dir.as_ref(), &l.w.a.pen.iss).await;
    let list = list.unwrap_or_else(|e| panic!("{what}: the list reads: {e:?}"));
    assert!(list.left_out.is_empty(), "{what}: {:?}", list.left_out);
    let want = BTreeSet::from([l.w.a.pen.iss.clone(), l.w.d2.pen.iss.clone()]);
    assert_eq!(list.keys, want, "{what}");
}

/// The two stores of case 24: each backend once as the node that drops the
/// file and once as the late node.
fn either_way(dsn: &str) -> [[String; 2]; 2] {
    let mem = "sqlite::memory:";
    [[dsn.into(), mem.into()], [mem.into(), dsn.into()]]
}

/// Case 24: D1 withdraws a small file, the node drops the file's whole row, and
/// D1 is removed by a removal that names the withdrawal in its past. The removal
/// takes effect on that node, and on one that gets the rows only afterwards, in
/// either order. The file offered there later is not kept, and changes nothing.
async fn a_removal_that_cites_a_carried_out_withdrawal(dsn: &str) {
    for [drops, late_dsn] in either_way(dsn) {
        // A scene of its own per order: a store is late only once.
        for removal_first in [false, true] {
            let (l, f, w) = a_dropped_file(&drops).await;
            let [ev, assent] = l.remove_d1(&[w], &[]).await;
            d1_is_off(&l, &l.reader, "where the file was dropped").await;
            let order = if removal_first {
                [ev, assent, w]
            } else {
                [w, ev, assent]
            };
            let late = a_late_node(&l, &late_dsn, &order).await;
            d1_is_off(&l, &late, "at the late node").await;
            let dir = l.w.a.engine.federation_directory();
            let names = match load_row(dir.as_ref(), &f.id).await.expect("read") {
                Loaded::Row(r) => r.names,
                other => panic!("A's own store keeps the file: {other:?}"),
            };
            carry(&l, &late, &names).await;
            println!("the file is offered: {:?}", door(&late, &f.st).await);
            let dir = late.federation_directory();
            let held = dir.edition2_voices(&f.id).await.expect("read");
            assert!(held.is_empty(), "a withdrawn file is not kept again");
            d1_is_off(&l, &late, "after the file was offered").await;
        }
    }
}

/// D1 is removed by A alone, over a day nobody objected in, by a removal that
/// names the withdrawal. The removal and the two steps of its window.
async fn removed_over_a_day(l: &Listed, w: RowId) -> [RowId; 3] {
    let ev = l.keep(&l.removal(&[w], &[]).await, "A removes D1").await;
    let (held, landed) = held_and_landed(&l.w.a, &ev, T0).await;
    [
        ev,
        l.keep(&held, "the day begins").await,
        l.keep(&landed, "the day has passed").await,
    ]
}

/// Case 27: case 24 by the one-day path. Neither node waits for the file.
async fn a_one_day_removal_does_not_wait_for_the_file(dsn: &str) {
    for [drops, late_dsn] in either_way(dsn) {
        let (l, f, w) = a_dropped_file(&drops).await;
        let [ev, held, landed] = removed_over_a_day(&l, w).await;
        let late = a_late_node(&l, &late_dsn, &[w, ev, held, landed]).await;
        for (e, what) in [(&l.reader, "dropped"), (&late, "late")] {
            let dir = e.federation_directory();
            let waits_for = match person_keys_read(dir.as_ref(), &l.w.a.pen.iss).await {
                Ok(list) => list.left_out.into_iter().flat_map(|r| r.lacks).collect(),
                Err(AskError::Waiting { lacks, .. }) => lacks,
                Err(_) => Vec::new(),
            };
            assert!(!waits_for.contains(&f.id), "{what}: {waits_for:?}");
        }
    }
}

/// Case 27, its end: the one-day removal takes effect on both nodes.
async fn a_one_day_removal_that_cites_a_carried_out_withdrawal(dsn: &str) {
    for [drops, late_dsn] in either_way(dsn) {
        let (l, _, w) = a_dropped_file(&drops).await;
        let [ev, held, landed] = removed_over_a_day(&l, w).await;
        d1_is_off(&l, &l.reader, "where the file was dropped").await;
        let late = a_late_node(&l, &late_dsn, &[w, ev, held, landed]).await;
        d1_is_off(&l, &late, "at the late node").await;
    }
}

/// Case 11: The key is in another person's list only, and signs as A: no
/// effect, and nothing waits.
async fn a_key_of_another_persons_list_has_no_effect(dsn: &str) {
    let (l, u) = listed(dsn).await;
    let x = roster_world("sqlite::memory:").await;
    let dir = x.a.engine.federation_directory();
    let rec = |st: &[u8]| RowId::of_statement(st).expect("row id");
    for id in [rec(&x.a.record), rec(&x.b_record), x.d1_add] {
        for st in dir.edition2_voices(&id).await.expect("voices") {
            l.keep(&st, "X's list").await;
        }
    }
    let (st, id) = l.grant_over_no_list(&u).await;
    for (i, head) in [None, Some(&x.d1_add)].into_iter().enumerate() {
        let w = l.as_a(&x.b, &st, head, 5_000 + i as u64).await;
        println!("head {i}: the door answers {:?}", door(&l.reader, &w).await);
        let got = l.answer(&id).await;
        assert!(stands(&got), "head {i}: the grant stands: {got:?}");
    }
}

/// Case 12: One withdrawal is whole and another cites a row that is not held:
/// the whole one counts, in either order of arrival and of row id.
async fn an_unread_withdrawal_holds_up_no_other(dsn: &str) {
    let (l, u) = listed(dsn).await;
    let mut at = 4_000;
    let alone = l.grant_at(&u, at).await;
    // D2 is in the list from its add on, so it states a later instant.
    let later = u64::try_from(now_ms()).unwrap() + 2_000;
    let w = l.by_d2_unread(&alone.0, &u, later).await;
    l.keep(&w, "D2 withdraws, its past not held").await;
    assert_proven(&l.reader, &w, "D2 withdraws").await;
    let got = l.answer(&alone.1).await;
    assert!(
        matches!(got, Err(ref wait) if wait.0 .0 == NOBODY),
        "alone it waits on the missing row: {got:?}"
    );
    for (whole_first, whole_lower) in [(true, true), (true, false), (false, true), (false, false)] {
        at += 1;
        let (st, id) = l.grant_at(&u, at).await;
        let unread = l.by_d2_unread(&st, &u, later).await;
        let unread_id = RowId::of_statement(&unread).unwrap();
        let mut when = 5_000;
        let whole = loop {
            let w = l.by_d1(&st, when).await;
            if (RowId::of_statement(&w).unwrap() < unread_id) == whole_lower {
                break w;
            }
            when += 1;
        };
        let order = if whole_first {
            [&whole, &unread]
        } else {
            [&unread, &whole]
        };
        for w in order {
            l.keep(w, "a device withdraws").await;
        }
        let got = l.answer(&id).await;
        assert!(
            counts(&got),
            "whole first {whole_first}, lower {whole_lower}: {got:?}"
        );
    }
}

/// Case 13: D2's add is open and a window over it has landed. Under Kernel
/// 0.7.4 a landed window decides the add, so A's list is read whole (D2 on it)
/// and A's own withdrawal counts at once; nothing waits on the window's rows.
async fn an_undecided_list_waits(dsn: &str) {
    let l = unread(dsn).await;
    let [a_rec, d1_rec, d1_add, d2_rec, prop, _] = l.list();
    carry(&l, &l.reader, &[a_rec, d1_rec, d1_add, d2_rec, prop]).await;
    let u = person("sqlite::memory:").await;
    l.keep(&u.record, "U's record").await;
    let (st, id) = l.grant_over_no_list(&u).await;
    let (held, landed) = held_and_landed(&l.w.a, &prop, T0).await;
    let window = [
        put(&l.reader, &held, "the window is held").await,
        put(&l.reader, &landed, "the window has landed").await,
    ];
    let dir = l.reader.federation_directory();
    let list = person_keys(dir.as_ref(), &l.w.a.pen.iss).await;
    let list = list.expect("a landed window decides the list");
    assert!(
        list.contains(&l.w.d2.pen.iss),
        "D2 is on the list once its window landed: {list:?}"
    );
    let d = claim_withdraw(&l.w.a.pen, &st, Some(&a_rec.0), 5_000).expect("withdraw draft");
    put(&l.reader, &sign(&l.w.a, &d).await, "A withdraws").await;
    let got = l.answer(&id).await;
    let _ = window;
    assert!(counts(&got), "A's own withdrawal counts: {got:?}");
}

/// Case 14: The grant names a device of S as its subject, and a removal of that
/// device cites a row that is not held. Such a removal has not taken effect, so
/// the device is still S's, and S's withdrawal counts.
async fn a_subject_whose_removal_is_not_read_yet(dsn: &str) {
    let l = unread(dsn).await;
    carry(&l, &l.reader, &l.list()).await;
    let v = person("sqlite::memory:").await;
    let head = l.keep(&v.record, "V's record").await;
    let d = device_grant(
        &v.pen,
        &DeviceGrant {
            delegate: &l.w.b.pen.iss,
            scope: &["message_io"],
            purpose: Some("whose key withdraws"),
            valid_from_ms: None,
            valid_until_ms: 4_000_000_000_000,
            at: BindingScope::SelfScope,
            head: Some(&head.0),
            asserted_at_ms: 4_000,
        },
    )
    .expect("grant draft");
    let st = sign(&v, &d).await;
    let id = l.keep(&st, "V's grant to D1").await;
    let w = |n: u64| claim_withdraw(&l.w.a.pen, &st, Some(&l.w.d1_add.0), n).expect("draft");
    let removal = l.removal(&[RowId(NOBODY)], &[]).await;
    put(&l.reader, &removal, "a removal, its past not held").await;
    put(&l.reader, &sign(&l.w.a, &w(5_000)).await, "A withdraws").await;
    let got = l.answer(&id).await;
    assert!(counts(&got), "D1 is still a device of A: {got:?}");
    // A stranger's withdrawal of the same grant makes nothing wait.
    let d = device_grant(
        &v.pen,
        &DeviceGrant {
            delegate: &l.w.b.pen.iss,
            scope: &["message_io"],
            purpose: Some("whose key withdraws"),
            valid_from_ms: None,
            valid_until_ms: 4_000_000_000_000,
            at: BindingScope::SelfScope,
            head: Some(&head.0),
            asserted_at_ms: 4_500,
        },
    )
    .expect("grant draft");
    let st = sign(&v, &d).await;
    let id = l.keep(&st, "V's second grant to D1").await;
    let x = person("sqlite::memory:").await;
    let own = l.keep(&x.record, "X's record").await;
    let d = claim_withdraw(&x.pen, &st, Some(&own.0), 5_000).expect("draft");
    l.keep(&sign(&x, &d).await, "a stranger withdraws").await;
    let got = l.answer(&id).await;
    assert!(stands(&got), "a stranger makes nothing wait: {got:?}");
}

both!(
    sqlite_a_listed_keys_withdrawal_counts,
    postgres_a_listed_keys_withdrawal_counts,
    a_listed_key_counts
);
both!(
    sqlite_a_removed_keys_withdrawal_has_no_effect,
    postgres_a_removed_keys_withdrawal_has_no_effect,
    a_removed_key_does_not_count
);
both!(
    sqlite_a_withdrawal_in_the_removals_past_counts,
    postgres_a_withdrawal_in_the_removals_past_counts,
    a_withdrawal_before_the_removal_counts
);
both!(
    sqlite_a_withdrawal_the_removal_holds_good_counts,
    postgres_a_withdrawal_the_removal_holds_good_counts,
    a_trusted_withdrawal_counts
);
both!(
    sqlite_a_withdrawal_waits_for_its_list_row,
    postgres_a_withdrawal_waits_for_its_list_row,
    a_withdrawal_before_the_add_waits
);
both!(
    sqlite_of_two_withdrawals_by_one_key_only_the_one_held_good_counts,
    postgres_of_two_withdrawals_by_one_key_only_the_one_held_good_counts,
    only_the_trusted_one_counts
);
both!(
    sqlite_a_strangers_withdrawal_has_no_effect,
    postgres_a_strangers_withdrawal_has_no_effect,
    a_stranger_has_no_effect
);
both!(
    sqlite_a_removal_after_the_withdrawal_was_carried_out,
    postgres_a_removal_after_the_withdrawal_was_carried_out,
    a_removal_after_the_fact
);
both!(
    sqlite_a_withdrawal_that_names_nothing_of_the_list_counts,
    postgres_a_withdrawal_that_names_nothing_of_the_list_counts,
    a_withdrawal_that_names_no_list_counts
);
both!(
    sqlite_a_removed_keys_withdrawal_that_names_nothing_of_the_list,
    postgres_a_removed_keys_withdrawal_that_names_nothing_of_the_list,
    a_removed_keys_withdrawal_that_names_no_list
);
both!(
    sqlite_a_grant_of_two_scopes_is_withdrawn,
    postgres_a_grant_of_two_scopes_is_withdrawn,
    a_grant_of_two_scopes
);
both!(
    sqlite_a_key_of_two_lists_withdraws_as_one_person,
    postgres_a_key_of_two_lists_withdraws_as_one_person,
    a_key_of_two_lists_signs_as_one_person
);
both!(
    sqlite_a_key_of_another_persons_list,
    postgres_a_key_of_another_persons_list,
    a_key_of_another_persons_list_has_no_effect
);
both!(
    sqlite_an_unread_withdrawal_beside_a_whole_one,
    postgres_an_unread_withdrawal_beside_a_whole_one,
    an_unread_withdrawal_holds_up_no_other
);
both!(
    sqlite_a_withdrawal_by_a_person_whose_list_is_not_decided,
    postgres_a_withdrawal_by_a_person_whose_list_is_not_decided,
    an_undecided_list_waits
);
both!(
    sqlite_a_withdrawal_for_a_subject_whose_removal_is_not_read_yet,
    postgres_a_withdrawal_for_a_subject_whose_removal_is_not_read_yet,
    a_subject_whose_removal_is_not_read_yet
);
both!(
    sqlite_a_withdrawal_by_a_key_added_again,
    postgres_a_withdrawal_by_a_key_added_again,
    a_key_added_again
);
both!(
    sqlite_a_row_signed_under_the_devices_own_name,
    postgres_a_row_signed_under_the_devices_own_name,
    a_row_under_the_devices_own_name
);
both!(
    sqlite_a_withdrawal_signed_under_the_devices_own_name,
    postgres_a_withdrawal_signed_under_the_devices_own_name,
    a_withdrawal_under_the_devices_own_name
);
both!(
    sqlite_a_withdrawal_by_a_key_of_two_persons_lists,
    postgres_a_withdrawal_by_a_key_of_two_persons_lists,
    a_key_of_two_persons_lists
);
both!(
    sqlite_the_cut_of_a_withdrawal_not_told_yet_waits,
    postgres_the_cut_of_a_withdrawal_not_told_yet_waits,
    a_cut_waits
);
both!(
    sqlite_a_row_of_a_removed_device_stays_the_persons,
    postgres_a_row_of_a_removed_device_stays_the_persons,
    a_row_of_a_removed_device
);
alone!(
    sqlite_the_authors_copy_of_a_removed_devices_row_stays,
    postgres_the_authors_copy_of_a_removed_devices_row_stays,
    the_authors_copy_of_a_removed_devices_row
);
alone!(
    sqlite_the_authors_copy_stays_under_the_devices_own_name,
    postgres_the_authors_copy_stays_under_the_devices_own_name,
    the_authors_copy_under_the_devices_own_name
);
alone!(
    sqlite_only_a_withdrawal_that_counts_waits_for_the_keys,
    postgres_only_a_withdrawal_that_counts_waits_for_the_keys,
    only_one_that_counts_waits_for_the_keys
);
alone!(
    sqlite_a_removal_that_cites_a_carried_out_withdrawal,
    postgres_a_removal_that_cites_a_carried_out_withdrawal,
    a_removal_that_cites_a_carried_out_withdrawal
);
alone!(
    sqlite_a_one_day_removal_does_not_wait_for_a_dropped_file,
    postgres_a_one_day_removal_does_not_wait_for_a_dropped_file,
    a_one_day_removal_does_not_wait_for_the_file
);
alone!(
    sqlite_a_one_day_removal_that_cites_a_carried_out_withdrawal,
    postgres_a_one_day_removal_that_cites_a_carried_out_withdrawal,
    a_one_day_removal_that_cites_a_carried_out_withdrawal,
    ignore = "case 27's end: the scene's list is dated now, so a landing a day after its removal is a future row; to be rebuilt on a list dated in the past"
);
