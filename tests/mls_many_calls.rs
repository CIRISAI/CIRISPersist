//! CIRISServer#1143 -- **what one admission to a call asks as the calls of a chat
//! add up**. Every call is a group of its own, and before each admission a host
//! asks Persist about every KeyPackage it holds. The cost of a question must not
//! grow with the calls ever made.
//!
//! The counted part (conclusions of the room per question) is asserted; the
//! times are printed. `MLS_CALLS` sets the number of calls. Both backends.
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::counters::counters;
use ciris_persist::ask::mls::{MlsState, Trees};
use ciris_persist::ask::produce::mls::{
    commit, key_package, leaf_vouch, welcome, CommitFacts, CommitMls, KeyPackageFacts,
    LeafVouchFacts, MlsRoom, VouchPlacement, WelcomeFacts,
};
use ciris_persist::ask::produce::{
    found_room, further_voice, Founder, Founding, GroupKind, Pen, RoomVoice,
};
use ciris_persist::ask::seats::group_id32;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::federation::erasable::with_disclosures;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Instant;

const DAY: u64 = 86_400_000;
/// Two of the four people, by their place in [`Room::people`].
const A: usize = 0;
const B: usize = 1;

struct Person {
    engine: Engine,
    pen: Pen,
}

/// One room of four founders, all rows on the first one's store.
struct Room {
    people: Vec<Person>,
    group: String,
    gid: [u8; 32],
    head: [u8; 32],
    vouches: BTreeSet<RowId>,
    /// Each person's vouch as signed, by their place.
    vouched: Vec<Vec<u8>>,
    at: u64,
}

fn admitted(o: &StatementOutcome) -> RowId {
    match o {
        StatementOutcome::Row { row_id, .. } | StatementOutcome::KeyPlane { row_id, .. } => *row_id,
        other => panic!("the door did not admit the row: {other:?}"),
    }
}

async fn person(seed: u8, dsn: &str) -> (Person, Vec<u8>) {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "mls-decided").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("mls-decided-{seed}"),
        Some(Arc::new(mldsa)),
        Some("mls-decided".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    let pen = Pen { kid, iss };
    (Person { engine, pen }, record)
}

impl Room {
    fn store(&self) -> &Engine {
        &self.people[A].engine
    }

    fn mls_room(&self) -> MlsRoom<'_> {
        MlsRoom {
            kind: GroupKind::Community,
            group: &self.group,
        }
    }

    /// A later instant for each row, so no two rows are the same bytes.
    fn tick(&mut self) -> u64 {
        self.at += 10;
        self.at
    }

    async fn put(&self, who: usize, d: &Draft) -> RowId {
        let st = self.people[who].engine.sign_draft(d).await.expect("sign");
        admitted(
            &self
                .store()
                .put_edition2_statement(&st, None)
                .await
                .expect("the door"),
        )
    }

    async fn new(dsn: &str) -> Room {
        let mut people = Vec::new();
        let mut records = Vec::new();
        for seed in [0xD1, 0xD2, 0xD3, 0xD4] {
            let (p, record) = person(seed, dsn).await;
            people.push(p);
            records.push(record);
        }
        let store = &people[A].engine;
        for r in &records {
            admitted(&store.put_edition2_statement(r, None).await.expect("record"));
        }
        let founders: Vec<Founder> = people
            .iter()
            .map(|p| Founder {
                key: p.pen.iss.clone(),
                role: None,
            })
            .collect();
        let founded = found_room(
            &people[A].pen,
            &Founding {
                kind: GroupKind::Community,
                name: "decided against",
                founders: &founders,
                duty_holders: &[],
                consensus_protocol: "majority",
                founded_at_ms: 1_000,
                nonce: &[0x6D; 32],
                membership: None,
                cites: &[],
                voice: None,
            },
        )
        .expect("found_room");
        let first = store.sign_draft(&founded.draft).await.expect("sign");
        let mut voices = vec![first.clone()];
        for p in &people[B..] {
            let d = further_voice(&first, &p.pen).expect("voice");
            voices.push(p.engine.sign_draft(&d).await.expect("sign"));
        }
        for v in &voices {
            store.put_edition2_statement(v, None).await.expect("voice");
        }
        let group = founded.group.clone();
        let (mut vouches, mut vouched) = (BTreeSet::new(), Vec::new());
        for (i, p) in people.iter().enumerate() {
            let leaf = [0x10 + u8::try_from(i).unwrap(); 32];
            let bd = leaf_vouch(
                &p.pen,
                &LeafVouchFacts {
                    suite: 77,
                    rooms: &[(&leaf[..], &group)],
                    valid_from_ms: 500,
                    valid_until_ms: 500 + 10 * DAY,
                    placement: VouchPlacement::SelfCollective,
                    voice: RoomVoice::Public,
                    asserted_at_ms: 2_000,
                },
            )
            .expect("vouch");
            let signed = p.engine.sign_draft(&bd.draft).await.expect("sign");
            let st = with_disclosures(&signed, &bd.disclosures.disclosures).expect("present");
            vouched.push(signed);
            vouches.insert(admitted(
                &store
                    .put_edition2_statement(&st, None)
                    .await
                    .expect("vouch"),
            ));
        }
        Room {
            gid: group_id32(&group).expect("group id"),
            head: RowId::of_statement(&first).expect("row id").0,
            people,
            group,
            vouches,
            vouched,
            at: 3_000,
        }
    }

    /// A KeyPackage of `who`; `names` is the one Commit it cites: a join row,
    /// or an ask.
    async fn package(&mut self, who: usize, names: Option<RowId>) -> RowId {
        let at = self.tick();
        let d = key_package(
            &self.people[who].pen,
            &KeyPackageFacts {
                room: self.mls_room(),
                message: &at.to_be_bytes(),
                voice: RoomVoice::Public,
                suite: 77,
                last_resort: false,
                kem_xwing_pubkey: None,
                joined_at: names.as_ref().map(|c| &c.0),
                asserted_at_ms: at,
            },
        )
        .expect("key package");
        self.put(who, &d).await
    }

    async fn commit(
        &mut self,
        who: usize,
        call: Option<[u8; 32]>,
        prev: Option<RowId>,
        follows: &[RowId],
        spends: &[RowId],
    ) -> RowId {
        let at = self.tick();
        let follows: Vec<[u8; 32]> = follows.iter().map(|r| r.0).collect();
        let spends: Vec<[u8; 32]> = spends.iter().map(|r| r.0).collect();
        let d = commit(
            &self.people[who].pen,
            &CommitFacts {
                room: self.mls_room(),
                message: &at.to_be_bytes(),
                head: &self.head,
                further_heads: &[],
                prev: prev.as_ref().map(|c| &c.0),
                further_prev: &[],
                spends: &spends,
                follows: &follows,
                mls: CommitMls { gen: 0, suite: 77 },
                call: call.as_ref(),
                tree: None,
                voice: RoomVoice::Public,
                asserted_at_ms: at,
            },
        )
        .expect("commit");
        self.put(who, &d).await
    }

    async fn welcome(&mut self, who: usize, member: usize, cites: RowId) -> RowId {
        let at = self.tick();
        let message = cde::encode(&Value::Array(vec![
            Value::Bytes(vec![7; 1120]),
            Value::Bytes(vec![9; 48]),
        ]));
        let d = welcome(
            &self.people[who].pen,
            &WelcomeFacts {
                member: &self.people[member].pen.iss,
                message: &message,
                commit: &cites.0,
                voice: RoomVoice::Public,
                asserted_at_ms: at,
            },
        )
        .expect("welcome");
        self.put(who, &d).await
    }
}

/// Every call: B offers a KeyPackage, A founds the call's group with it and
/// welcomes B, and B's join row names the Commit.
async fn many_calls(dsn: &str) {
    #[cfg(feature = "test-anchor")]
    ciris_persist::ask::mls::ASKED_BOTH_WAYS.store(false, std::sync::atomic::Ordering::Relaxed);
    let calls: u8 = std::env::var("MLS_CALLS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(12);
    let mut r = Room::new(dsn).await;
    let (mut spent, mut joins) = (Vec::new(), Vec::new());
    let mut st = MlsState {
        trees: std::collections::BTreeMap::new(),
        vouches: r.vouches.clone(),
    };
    let ab = vec![r.people[A].pen.iss.clone(), r.people[B].pen.iss.clone()];
    for n in 1..=calls {
        let kp = r.package(B, None).await;
        let c = r.commit(A, Some([n; 32]), None, &[], &[kp]).await;
        let w = r.welcome(A, B, c).await;
        joins.push(r.package(B, Some(c)).await);
        spent.push((kp, c));
        st.trees.insert(c, ab.clone());
        if n % 4 != 0 {
            continue;
        }
        let (e, stated) = (r.store(), Trees::Stated(&st));
        let me = std::slice::from_ref(&r.people[B].pen.iss);
        let (c0, t) = (counters().sets_concluded, Instant::now());
        for (kp, c) in &spent {
            let by = e.mls_key_package_spent_by(&r.gid, kp, stated).await;
            assert_eq!(by.expect("spent by"), BTreeSet::from([*c]));
        }
        for kp in &joins {
            let gone = e.mls_key_package_spent(&r.gid, kp, stated).await;
            assert!(!gone.expect("spent"), "a join row no Commit cites");
        }
        let (packages, asked) = (t.elapsed(), u64::from(n) * 2);
        let concluded = counters().sets_concluded - c0;
        let t = Instant::now();
        let served = e.mls_key_package_servable(&spent[0].0, stated).await;
        assert!(!served.expect("served"), "a spent one is withheld");
        let served = t.elapsed();
        let t = Instant::now();
        assert!(e.mls_welcome_counts(&w, stated).await.expect("counts"));
        let counts = t.elapsed();
        let t = Instant::now();
        let start = e.mls_is_welcome_start(&r.gid, me, &c, stated).await;
        assert!(start.expect("start"));
        let starts = t.elapsed();
        let t = Instant::now();
        let stands = e.mls_branch_standing(&r.gid, me, &c, stated).await;
        assert!(stands.expect("stands"));
        println!(
            "PROBE after {n:3} calls: one package {:4} ms, {concluded:5} conclusions for {asked}; \
             served {:4} ms; a Welcome {:4} ms; a start {:4} ms; a branch {:4} ms",
            packages.as_millis() / u128::from(asked),
            served.as_millis(),
            counts.as_millis(),
            starts.as_millis(),
            t.elapsed().as_millis(),
        );
        // The counter is the process's: other tests of this file may add a few.
        assert!(
            concluded <= asked * 4 || std::env::var_os("MLS_CALLS").is_some(),
            "{concluded} conclusions for {asked} questions after {n} calls"
        );
    }
}

/// The answers about one call beside an earlier one, asked over the call's own
/// rows and over the room's: before B is welcomed, while it joins, once it has said
/// so, after it committed, and where it is added AGAIN.
async fn beside_an_earlier_call(dsn: &str) {
    let mut r = Room::new(dsn).await;
    let mut st = MlsState {
        trees: std::collections::BTreeMap::new(),
        vouches: r.vouches.clone(),
    };
    let ab = vec![r.people[A].pen.iss.clone(), r.people[B].pen.iss.clone()];
    let mut commits = Vec::new();
    for call in [[1; 32], [2; 32]] {
        let call = Some(call);
        let kp = r.package(B, None).await;
        let c1 = r.commit(A, call, None, &[], &[kp]).await;
        st.trees.insert(c1, ab.clone());
        commits.push(c1);
        same(&r, &st, &commits).await;
        r.welcome(A, B, c1).await;
        same(&r, &st, &commits).await;
        r.package(B, Some(c1)).await;
        same(&r, &st, &commits).await;
        let c2 = r.commit(B, call, Some(c1), &[], &[]).await;
        st.trees.insert(c2, ab.clone());
        commits.push(c2);
        same(&r, &st, &commits).await;
        // Added again: a fresh package, a Commit that spends it, a Welcome.
        let kp = r.package(B, None).await;
        let c3 = r.commit(A, call, Some(c2), &[], &[kp]).await;
        st.trees.insert(c3, ab.clone());
        commits.push(c3);
        r.welcome(A, B, c3).await;
        same(&r, &st, &commits).await;
        r.package(B, Some(c3)).await;
        same(&r, &st, &commits).await;
    }
}

/// **The one case the whole room is needed for.** B is in call 1, takes its vouch
/// back (which asks to be let in anew) and vouches again. A lets it in anew in
/// call 2 and then in call 1. The ask was answered by call 2, so B's Welcome to
/// call 1 is no start: read from call 1 alone it would look like one.
async fn let_in_anew_elsewhere(dsn: &str) {
    let mut r = Room::new(dsn).await;
    let ab = vec![r.people[A].pen.iss.clone(), r.people[B].pen.iss.clone()];
    let mut trees = std::collections::BTreeMap::new();
    let (one, two) = (Some([1; 32]), Some([2; 32]));
    let kp = r.package(B, None).await;
    let c1 = r.commit(A, one, None, &[], &[kp]).await;
    r.welcome(A, B, c1).await;
    r.package(B, Some(c1)).await;
    let at = r.tick();
    let d = r
        .store()
        .mls_leaf_vouch_withdrawal(&r.people[B].pen, &r.vouched[B], r.mls_room(), at)
        .await
        .expect("withdrawal");
    let asks = r.put(B, &d).await;
    let leaf = [0x77; 32];
    let bd = leaf_vouch(
        &r.people[B].pen,
        &LeafVouchFacts {
            suite: 77,
            rooms: &[(&leaf[..], &r.group)],
            valid_from_ms: 500,
            valid_until_ms: 500 + 10 * DAY,
            placement: VouchPlacement::SelfCollective,
            voice: RoomVoice::Public,
            asserted_at_ms: r.at + 5,
        },
    )
    .expect("vouch");
    let signed = r.people[B]
        .engine
        .sign_draft(&bd.draft)
        .await
        .expect("sign");
    let st = with_disclosures(&signed, &bd.disclosures.disclosures).expect("present");
    let anew = r.store().put_edition2_statement(&st, None).await;
    r.vouches.insert(admitted(&anew.expect("vouch")));
    let (kp2, kp3) = (r.package(B, None).await, r.package(B, None).await);
    let c2 = r.commit(A, two, None, &[asks], &[kp2]).await;
    let c3 = r.commit(A, one, Some(c1), &[asks], &[kp3]).await;
    r.welcome(A, B, c3).await;
    for c in [c1, c2, c3] {
        trees.insert(c, ab.clone());
    }
    let me = std::slice::from_ref(&r.people[B].pen.iss);
    let mut st = MlsState {
        trees,
        vouches: r.vouches.clone(),
    };
    let start = |st: MlsState| {
        let (e, gid) = (r.store(), &r.gid);
        async move {
            e.mls_is_welcome_start(gid, me, &c3, Trees::Stated(&st))
                .await
                .expect("start")
        }
    };
    assert!(!start(st.clone()).await, "call 2 answered the ask");
    // With call 2's tree not stated its Commit does not stand and answers nothing.
    st.trees.remove(&c2);
    assert!(start(st).await, "nobody else answered it");
}

/// Every Commit is a start of A and of B just where the whole reading says so, and
/// the branch each reads is answered (a test build asks that both ways itself).
async fn same(r: &Room, st: &MlsState, commits: &[RowId]) {
    #[cfg(feature = "test-anchor")]
    ciris_persist::ask::mls::ASKED_BOTH_WAYS.store(true, std::sync::atomic::Ordering::Relaxed);
    for who in [A, B] {
        let me = std::slice::from_ref(&r.people[who].pen.iss);
        let e = r.store();
        let all = e.mls_welcome_starts(&r.gid, me, Trees::Stated(st)).await;
        let all = all.expect("starts");
        for c in commits {
            let one = e.mls_is_welcome_start(&r.gid, me, c, Trees::Stated(st));
            assert_eq!(one.await.expect("start"), all.contains(c));
            let stands = e.mls_branch_standing(&r.gid, me, c, Trees::Stated(st));
            stands.await.expect("standing");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_let_in_anew_by_another_call() {
    let_in_anew_elsewhere("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_let_in_anew_by_another_call() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let_in_anew_elsewhere(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_call_reads_alike_beside_an_earlier_one() {
    beside_an_earlier_call("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_call_reads_alike_beside_an_earlier_one() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    beside_an_earlier_call(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_many_calls_in_one_chat() {
    many_calls("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_many_calls_in_one_chat() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    many_calls(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}
