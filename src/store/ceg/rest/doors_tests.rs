//! What a few doors keep, beside SQLite, and what this store does with a damaged or a lost one of them.
use std::path::Path;

use chrono::TimeDelta;
use serde_json::json;

use super::*;
use crate::federation::attestation_admit::{
    plan_hard_case_row, AttestationStore, HardCaseAttester, PlanInstants,
};
use crate::federation::{BlackholeRules, BlobStorage, FederationDirectory};
use crate::store::SqliteBackend;

const NODES: [&str; 3] = ["node a", "node b", "node c"];

fn at(us: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_nanos(1_790_000_000_000_000_000 + us * 1_000 + us % 3)
}

/// The same event, whoever saw it: `n` names it, and with it all that it says.
fn event(n: u64) -> HardCaseEvent {
    HardCaseEvent {
        event_id: format!("event-{n}"),
        kind: ["contradiction", "admin", "watch:late"][(n % 3) as usize].into(),
        target_key_id: n.is_multiple_of(2).then(|| format!("Quokka-{n}")),
        subject_key_id: None,
        detail: json!({"n": n, "list": [1, 2.50, null]}),
        // some are of one instant
        emitted_at: at((n / 2) as i64),
        emitter_key_id: "whoever says so".into(),
    }
}

fn seen_by(node: &str, event: &HardCaseEvent) -> PlannedHardCase {
    let by = HardCaseAttester {
        key_id: node.into(),
        identity_type: "agent".into(),
    };
    let now = crate::host::clock::now();
    let instants = PlanInstants {
        fold_at: now,
        received_at: now,
    };
    plan_hard_case_row(event, &by, instants).unwrap()
}

struct Pair {
    old: SqliteBackend,
    new: CegBackend,
}

async fn open(folder: &Path) -> Pair {
    let file = folder.join("old.db");
    let old = SqliteBackend::open(file.to_string_lossy()).await.unwrap();
    crate::store::Backend::run_migrations(&old).await.unwrap();
    // a row needs its signer's key there, and the keys are not what is looked at here
    let off = old
        .conn_handle()
        .lock()
        .execute_batch("PRAGMA foreign_keys=OFF");
    off.unwrap();
    let new = CegBackend::open(folder.join("new")).await.unwrap();
    Pair { old, new }
}

/// The rules without their times and hashes, which the two stores make each for itself. That the hash is that of the
/// words is asked here.
async fn rules(
    d: &dyn BlackholeRules,
) -> Vec<(Vec<u8>, Option<DateTime<Utc>>, Option<String>, i64)> {
    let rules = d.blackhole_list().await.unwrap();
    let plain = rules.into_iter().map(|r| {
        let hash = compute_blackhole_row_hash(&r.identity_hash, &r.until, &r.reason, &r.added_at);
        assert_eq!(r.persist_row_hash, hash.unwrap());
        (r.identity_hash, r.until, r.reason, r.hits)
    });
    plain.collect()
}

async fn events(d: &dyn FederationDirectory, f: &HardCaseFilter) -> Vec<HardCaseEvent> {
    d.list_hard_case_events(f.clone()).await.unwrap()
}

async fn every_read(p: &Pair) {
    assert_eq!(rules(&p.new).await, rules(&p.old).await);
    for kind in [None, Some("admin"), Some("nothing")] {
        for since in [None, Some(at(4)), Some(at(9))] {
            for by in [None, Some(NODES[0]), Some(NODES[1])] {
                let f = HardCaseFilter {
                    kind: kind.map(Into::into),
                    since,
                    emitter_key_id: by.map(Into::into),
                };
                assert_eq!(events(&p.new, &f).await, events(&p.old, &f).await, "{f:?}");
            }
        }
    }
    for room in ["room a", "room b"] {
        for minter in NODES {
            let old = p.old.community_dek_retain_past_epochs(room, minter).await;
            let new = p.new.community_dek_retain_past_epochs(room, minter).await;
            assert_eq!(new.unwrap(), old.unwrap());
        }
    }
}

/// Numbers that are the same at every run.
struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: u64) -> u64 {
        let next = self.0.wrapping_mul(6_364_136_223_846_793_005);
        self.0 = next.wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % sides
    }
}

async fn a_step(p: &Pair, d: &mut Dice) {
    let both: [&dyn BlackholeRules; 2] = [&p.old, &p.new];
    let id = [d.roll(8) as u8; 16];
    match d.roll(8) {
        0..=2 => {
            let until = (d.roll(3) > 0).then(|| at(d.roll(20) as i64));
            let reason = [None, Some("noise"), Some("")][d.roll(3) as usize];
            for b in both {
                b.blackhole_upsert(&id, until, reason).await.unwrap();
            }
        }
        3 => {
            for b in both {
                b.blackhole_record_hit(&id).await.unwrap();
            }
        }
        4 if d.roll(3) == 0 => {
            let now = at(d.roll(20) as i64);
            let old = p.old.blackhole_prune_expired(now).await.unwrap();
            assert_eq!(p.new.blackhole_prune_expired(now).await.unwrap(), old);
        }
        4 => {
            for b in both {
                b.blackhole_remove(&id).await.unwrap();
            }
        }
        5 | 6 => {
            let case = seen_by(NODES[d.roll(3) as usize], &event(d.roll(24)));
            p.old.store_planned_hard_case(case.clone()).await.unwrap();
            p.new.store_planned_hard_case(case).await.unwrap();
        }
        _ => {
            let (room, by) = (
                ["room a", "room b"][d.roll(2) as usize],
                NODES[d.roll(3) as usize],
            );
            let keep = [None, Some(0), Some(7), Some(u64::MAX)][d.roll(4) as usize];
            let old = p.old.community_dek_set_retain_past_epochs(room, by, keep);
            old.await.unwrap();
            let new = p.new.community_dek_set_retain_past_epochs(room, by, keep);
            new.await.unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_answers_as_sqlite() {
    let folder = tempfile::tempdir().unwrap();
    let mut p = open(folder.path()).await;
    let mut d = Dice(1389);
    for step in 0..600 {
        a_step(&p, &mut d).await;
        if step % 10 == 0 {
            every_read(&p).await;
        }
        if step % 200 == 199 {
            drop(p);
            p = open(folder.path()).await;
            every_read(&p).await;
        }
    }
    // the steps were such that there was something to read
    assert!(rules(&p.new).await.len() > 2);
    assert!(events(&p.new, &HardCaseFilter::default()).await.len() > 12);
}

/// How many facts a space has. A row that no list shows is seen by no other test.
async fn facts_in(new: &CegBackend, space: ceg_store::types::Space) -> usize {
    let count = new.store::<_, Error, _>("a test", move |s| Ok(under(s, space, &[])?.len()));
    count.await.unwrap()
}

/// Where another key has the id, this node's row goes beside it, once, and the list tells what this node saw.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_key_has_the_id_of_a_hard_case() {
    let folder = tempfile::tempdir().unwrap();
    let p = open(folder.path()).await;
    let (e, all) = (event(1), HardCaseFilter::default());
    for (node, tells, rows) in [
        (NODES[1], NODES[1], 1),
        (NODES[0], NODES[0], 2),
        (NODES[0], NODES[0], 2),
        (NODES[1], NODES[0], 2),
    ] {
        let case = seen_by(node, &e);
        p.old.store_planned_hard_case(case.clone()).await.unwrap();
        p.new.store_planned_hard_case(case).await.unwrap();
        let there = events(&p.new, &all).await;
        assert_eq!(there, events(&p.old, &all).await);
        assert_eq!(there.len(), 1);
        assert_eq!(there[0].emitter_key_id, tells);
        assert_eq!(facts_in(&p.new, spaces::ATTESTATIONS).await, rows);
        let sql = "SELECT count(*) FROM federation_attestations";
        let old = p.old.conn_handle();
        let held: i64 = old.lock().query_row(sql, [], |r| r.get(0)).unwrap();
        assert_eq!(held, rows as i64);
    }
}

/// Change one byte of the text that the store's facts have in this place. The store is closed.
fn damage(folder: &Path, text: &str) {
    let mut places = 0;
    for entry in std::fs::read_dir(folder).unwrap() {
        let entry = entry.unwrap();
        if !entry.file_name().to_string_lossy().starts_with("own-") {
            continue;
        }
        let mut bytes = std::fs::read(entry.path()).unwrap();
        for i in 0..bytes.len().saturating_sub(text.len()) {
            if bytes[i..].starts_with(text.as_bytes()) {
                bytes[i] ^= 1;
                places += 1;
            }
        }
        std::fs::write(entry.path(), bytes).unwrap();
    }
    assert!(places > 0, "{text} is in no fact");
}

/// A damaged fact is an error for who asks for it, and a list serves the rest. The next write mends it, and it can be removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_served_of_damaged_facts() {
    let folder = tempfile::tempdir().unwrap();
    let (a, b, c) = ([1; 16], [2; 16], [3; 16]);
    let all = HardCaseFilter::default();
    let new = CegBackend::open(folder.path()).await.unwrap();
    new.blackhole_upsert(&a, Some(at(1)), Some("Zorilla"))
        .await
        .unwrap();
    new.blackhole_record_hit(&a).await.unwrap();
    new.blackhole_upsert(&b, Some(at(1)), Some("Numbat"))
        .await
        .unwrap();
    new.blackhole_upsert(&c, Some(at(1)), None).await.unwrap();
    let case = seen_by(NODES[0], &event(2));
    new.store_planned_hard_case(case.clone()).await.unwrap();
    let whole = seen_by(NODES[0], &event(3));
    new.store_planned_hard_case(whole).await.unwrap();
    new.community_dek_set_retain_past_epochs("Potoroo", "me", Some(3))
        .await
        .unwrap();
    drop(new);
    for text in ["Zorilla", "Numbat", "Quokka-2", "Potoroo"] {
        damage(folder.path(), text);
    }
    let new = CegBackend::open(folder.path()).await.unwrap();
    assert!(new.absence().sure(), "each key is known");
    let left = new.blackhole_list().await.unwrap();
    assert_eq!(left.len(), 1, "the rest is served");
    assert_eq!(left[0].identity_hash, c);
    // and the host is told whose rules are damaged, and what to do
    let told = new.news().damaged;
    assert_eq!((told.len(), told[0].kind), (1, "BLACKHOLE"));
    assert_eq!(told[0].keys, [a.to_vec(), b.to_vec()]);
    assert!(told[0].mended_by.is_some());
    new.blackhole_record_hit(&a).await.unwrap_err();
    let left = new.list_hard_case_events(all.clone()).await.unwrap();
    assert_eq!(
        left,
        [event(3)].map(|e| HardCaseEvent {
            emitter_key_id: NODES[0].into(),
            ..e
        })
    );
    assert_eq!(new.news().damaged[0].kind, "ATTESTATIONS");
    assert_eq!(new.absence().given("list_hard_case_events"), 1);
    assert_eq!(new.absence().given("blackhole_list"), 2, "two rules");
    let keep = async || new.community_dek_retain_past_epochs("Potoroo", "me").await;
    keep().await.unwrap_err();

    // the whole one goes, and the damaged ones stay
    assert_eq!(new.blackhole_prune_expired(at(2)).await.unwrap(), 1);
    assert_eq!(facts_in(&new, spaces::BLACKHOLE).await, 2);
    new.blackhole_remove(&b).await.unwrap();
    new.blackhole_upsert(&a, None, Some("Zorilla"))
        .await
        .unwrap();
    let there = new.blackhole_list().await.unwrap();
    assert_eq!((there.len(), there[0].hits), (1, 0), "it begins anew");
    new.store_planned_hard_case(case).await.unwrap();
    assert_eq!(new.list_hard_case_events(all).await.unwrap().len(), 2);
    new.community_dek_set_retain_past_epochs("Potoroo", "me", None)
        .await
        .unwrap();
    assert_eq!(keep().await.unwrap(), None);
    assert_eq!(facts_in(&new, spaces::KEEP_EPOCHS).await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn records_lost_stop_nothing_and_each_answer_is_counted() {
    let folder = tempfile::tempdir().unwrap();
    let new = CegBackend::open(folder.path()).await.unwrap();
    new.blackhole_upsert(&[1; 16], None, None).await.unwrap();
    new.community_dek_set_retain_past_epochs("a", "me", Some(3))
        .await
        .unwrap();
    drop(new);
    crate::store::ceg::lost::say(folder.path()).unwrap();
    let new = CegBackend::open(folder.path()).await.unwrap();
    let given = |read| new.absence().given(read);
    assert_eq!(new.blackhole_list().await.unwrap().len(), 1);
    let cases = new.list_hard_case_events(HardCaseFilter::default()).await;
    assert!(cases.unwrap().is_empty());
    let other = new.community_dek_retain_past_epochs("b", "me").await;
    assert_eq!(other.unwrap(), None);
    assert_eq!(new.attesting_identity_type("nobody").await.unwrap(), None);
    for read in [
        "blackhole_list",
        "list_hard_case_events",
        "community_dek_retain_past_epochs",
        "lookup_public_key",
    ] {
        assert_eq!(given(read), 1, "{read}");
    }
    let known = new.community_dek_retain_past_epochs("a", "me").await;
    assert_eq!(known.unwrap(), Some(3));
    // it was found, so nothing is wrong with it
    assert_eq!(given("community_dek_retain_past_epochs"), 1);
}
