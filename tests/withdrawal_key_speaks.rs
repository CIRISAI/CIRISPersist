//! A withdrawal counts while its key speaks for the person it signs as: the
//! person's list seats the key, and a removal of the key reaches the
//! withdrawal (it is in the removal's past, or the removal names it under
//! `refs.trusted_through`). Both backends for the store that reads; postgres
//! runs when `CIRIS_PERSIST_TEST_PG_URL` is set. Every key signs on a store of
//! its own, so the reading store signs none of the rows.

#![cfg(feature = "sqlite")]

#[macro_use]
#[path = "common/unread_world.rs"]
mod uw;

use ciris_persist::ask::moderation::VoteState;
use ciris_persist::ask::produce::{
    claim_withdraw, device_grant, evict_device, file_row, found_room, BindingScope, ContentFacts,
    DeviceGrant, Eviction, FileAddress, FileBody, Founder, Founding, GrantPlacement, GroupKind,
    Pen, RoomVoice,
};
use ciris_persist::ask::rows::{load_row, Loaded};
use ciris_persist::ask::seats::person_keys;
use ciris_persist::ask::withdrawals::{withdrawn_held, Withdrawn};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::Engine;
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
        let d = device_grant(
            &self.w.a.pen,
            &DeviceGrant {
                delegate: &delegate.pen.iss,
                scope: &["message_io"],
                purpose: Some("whose key withdraws"),
                valid_from_ms: None,
                valid_until_ms: 4_000_000_000_000,
                at: BindingScope::SelfScope,
                head: Some(&self.w.d1_add.0),
                asserted_at_ms: at,
            },
        )
        .expect("grant draft");
        let st = sign(&self.w.a, &d).await;
        let id = self.keep(&st, "A's grant").await;
        (st, id)
    }

    /// D1's withdrawal of `target` as A, naming A's list row that seats D1.
    async fn by_d1(&self, target: &[u8], at: u64) -> Vec<u8> {
        self.by_d1_at(target, &self.w.d1_add, at).await
    }

    async fn by_d1_at(&self, target: &[u8], head: &RowId, at: u64) -> Vec<u8> {
        let pen = Pen {
            kid: self.w.b.pen.kid,
            iss: self.w.a.pen.iss.clone(),
        };
        let d = claim_withdraw(&pen, target, Some(&head.0), at).expect("withdraw draft");
        sign(&self.w.b, &d).await
    }

    /// A and D2 remove D1 from the list: `past` are rows the removal has in
    /// its past, `trusted` the rows of D1 it names as held good.
    async fn remove_d1(&self, past: &[RowId], trusted: &[RowId]) {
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
        let st = sign(&self.w.a, &d).await;
        let ev = self.keep(&st, "A removes D1").await;
        let assent = self.w.vote(&self.w.d2, VoteState::Assent, &ev).await;
        self.keep(&assent, "D2's assent").await;
        let dir = self.reader.federation_directory();
        let live = person_keys(dir.as_ref(), &self.w.a.pen.iss)
            .await
            .expect("the list reads");
        assert_eq!(
            live,
            BTreeSet::from([self.w.a.pen.iss.clone(), self.w.d2.pen.iss.clone()]),
            "D1 is removed"
        );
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

/// Two files of A in a room of A's: one with its bytes in its row, one with
/// its bytes beside it. (statement, row, digest) of each.
async fn files(l: &Listed) -> [(Vec<u8>, RowId, [u8; 32]); 2] {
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
            &a.pen,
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
        let st = a.engine.sign_blind_draft(&d).await.expect("signs");
        let id = l.keep(&st, "A's file").await;
        l.reader
            .put_file_bytes(&id, &bytes)
            .await
            .expect("the bytes are kept");
        out.push((st, id, sha));
    }
    out.try_into().expect("two files")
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
    for (i, (fst, fid, _)) in files.iter().enumerate() {
        let w = l.by_d1(fst, 6_000 + i as u64).await;
        put(&l.reader, &w, "the removed key withdraws a file").await;
        assert!(row_held(&l, fid).await, "file {i}: the row stays");
        assert!(stands(&l.answer(fid).await), "file {i}: it stands");
    }
    assert!(bytes_held(&l, &files[1].2).await, "the file's bytes stay");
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

/// Case 8: The removal arrives after the withdrawal was carried out: every reading
/// answers without an error and no byte is held again. What each reading
/// answers is printed.
async fn a_removal_after_the_fact(dsn: &str) {
    let (l, u) = listed(dsn).await;
    let (st, id) = l.grant(&u).await;
    let files = files(&l).await;
    put(&l.reader, &l.by_d1(&st, 5_000).await, "D1 withdraws").await;
    for (i, (fst, ..)) in files.iter().enumerate() {
        let w = l.by_d1(fst, 6_000 + i as u64).await;
        put(&l.reader, &w, "D1 withdraws a file").await;
    }
    assert!(counts(&l.answer(&id).await), "it counted");
    assert!(!bytes_held(&l, &files[1].2).await, "the bytes are cut");
    let small_before = row_held(&l, &files[0].1).await;
    l.remove_d1(&[], &[]).await;
    assert!(
        !bytes_held(&l, &files[1].2).await,
        "the bytes do not come back"
    );
    assert_eq!(
        row_held(&l, &files[0].1).await,
        small_before,
        "the removal changes no held row"
    );
    println!("the grant after the removal: {:?}", l.answer(&id).await);
    println!("the large file after it: {:?}", l.answer(&files[1].1).await);
    println!("the small file's row held before and after: {small_before}");
    let again = door(&l.reader, &files[0].0).await;
    println!("the small file offered again: {again:?}");
    println!("held after the offer: {}", row_held(&l, &files[0].1).await);
    panic!("the answers are printed above");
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
