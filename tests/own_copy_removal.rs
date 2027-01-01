//! A device removed from the author's list through a landed eviction does not
//! delete the copies it kept: the decision made when it was on the list
//! stands until the person answers. A withdrawal that comes after the removal
//! makes it an ordinary holder, so that copy is deleted at once. SQLite.

#![cfg(feature = "sqlite")]

#[path = "common/erase_scene.rs"]
mod erase_scene;

#[path = "common/lose_a_purge.rs"]
mod lose_a_purge;

use ciris_persist::ask::moderation::{roster_vote, VoteState};
use ciris_persist::ask::own_copy::Answer;
use ciris_persist::ask::produce::{
    evict_device, further_voice, key_record, occurrence, BindingScope, Eviction, GrantPlacement,
    KeyRecord, Occurrence, OccurrenceKind,
};
use ciris_persist::ask::seats::person_keys;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::Engine;
use erase_scene::*;

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
}

async fn put_all(es: &[&Engine], st: &[u8]) -> RowId {
    for e in es {
        e.put_edition2_statement(st, None).await.expect("held");
    }
    RowId::of_statement(st).expect("row id")
}

fn issued<'a>(p: &'a Person, dev: &'a Person) -> KeyRecord<'a> {
    KeyRecord {
        key: &dev.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&p.pen.iss),
    }
}

fn add<'a>(a: &'a Person, head: &'a RowId, dev: &'a Person, at: u64) -> Occurrence<'a> {
    Occurrence {
        kind: OccurrenceKind::DeviceUnderPerson {
            bound_key_types: &["user"],
        },
        identity_key_id: &a.pen.iss,
        occurrence_key_id: &dev.pen.iss,
        device_class: "phone",
        asserted_at_ms: at,
        valid_until_ms: None,
        hardware_attestation: None,
        encryption_pubkeys: None,
        transport: None,
        dial_hints: &[],
        head: &head.0,
        further_heads: &[],
        cites: &[],
        room_binding_xwing_pubkey: None,
        for_key_id: None,
        at: BindingScope::SelfScope,
    }
}

async fn sign(p: &Person, d: &ciris_persist::federation::edition2::emit::Draft) -> Vec<u8> {
    p.engine.sign_draft(d).await.expect("sign")
}

async fn vote(a: &Person, who: &Person, proposal: RowId) -> Vec<u8> {
    let dir = a.engine.federation_directory();
    let d = roster_vote(
        dir.as_ref(),
        &who.pen,
        VoteState::Assent,
        &a.pen.iss,
        &proposal.0,
        &a.pen.iss,
        None,
        now_ms() + 1_000,
    )
    .await
    .expect("vote draft");
    who.engine.sign_draft(&d).await.expect("sign vote")
}

/// The id under which the word "keep" for this row is noted (`src/ask/own_copy.rs`).
fn word_kept(row: &RowId) -> String {
    use sha2::Digest as _;
    let said = serde_json::json!({ "own_copy": "kept", "target": row.hex() }).to_string();
    hex::encode(sha2::Sha256::digest(said.as_bytes()))
}

/// `lost`: the word "keep" is lost, once while the device is on the list and once after it was removed. `twice`: something else
/// was lost before the word was said, so that the word goes with a second loss.
async fn body(dsn_n: &str, scan: Scan, lost: bool, twice: bool) {
    let m = "sqlite::memory:";
    #[allow(unused_mut, unused_assignments)] // a loss starts the node again
    let (a, b, d2, mut n) = (
        person(0xB1, m).await,
        person(0xB2, m).await,
        person(0xB3, m).await,
        person(0xB4, dsn_n).await,
    );
    #[cfg(feature = "ceg-under-test")]
    let folder = std::path::Path::new(dsn_n.strip_prefix("sqlite:///").expect("a file"))
        .with_file_name("other.db.ceg");
    #[cfg(feature = "ceg-under-test")]
    if twice {
        _ = std::mem::replace(&mut n, person(0xB4, m).await);
        ciris_persist::store::ceg::for_tests::say_facts_were_lost(&folder).expect("said");
        n = person(0xB4, dsn_n).await;
    }
    let both = [&a.engine, &n.engine];
    put_all(&both, &a.record).await;
    let head = RowId::of_statement(&a.record).unwrap();
    // b is the person's first added device; d2 is proposed and b assents.
    let rec1 = sign(&b, &key_record(&issued(&a, &b)).unwrap()).await;
    put_all(&both, &rec1).await;
    let d1_add_st = sign(&a, &occurrence(&a.pen, &add(&a, &head, &b, 2_000)).unwrap()).await;
    let d1_voice = sign(&b, &further_voice(&d1_add_st, &b.pen).unwrap()).await;
    let d1_add = put_all(&both, &d1_add_st).await;
    put_all(&both, &d1_voice).await;
    let rec2 = sign(&d2, &key_record(&issued(&a, &d2)).unwrap()).await;
    put_all(&both, &rec2).await;
    let prop_st = sign(
        &a,
        &occurrence(&a.pen, &add(&a, &d1_add, &d2, now_ms())).unwrap(),
    )
    .await;
    let d2_voice = sign(&d2, &further_voice(&prop_st, &d2.pen).unwrap()).await;
    let prop = put_all(&both, &prop_st).await;
    put_all(&both, &d2_voice).await;
    let yes = vote(&a, &b, prop).await;
    let yes_id = put_all(&both, &yes).await;
    let list = || async {
        let dir = n.engine.federation_directory();
        person_keys(dir.as_ref(), &a.pen.iss).await.expect("list")
    };
    assert!(list().await.contains(&d2.pen.iss), "d2 is on the list");
    // This node is d2's device.
    n.engine
        .set_local_device_keys([d2.pen.iss.clone()].into_iter().collect())
        .await
        .expect("keys told");
    // A row withdrawn while d2 is on the list: the copy stays.
    let mark1 = "REMOVAL-KEPT-MARK";
    let (fa1, chat1, head1, _) = chat_in_room(&a, &a, mark1, 21).await;
    let w1 = withdraw_chat(&a, &chat1, &head1).await;
    for st in [&fa1, &chat1, &w1] {
        put_all(&[&n.engine], st).await;
    }
    let row1 = RowId::of_statement(&chat1).unwrap();
    assert!(
        scan.count(mark1.as_bytes()).await.1 > 0,
        "kept while on the list"
    );
    if lost {
        // While the device is on the list nothing is lost by it: the rule says "keep" again and notes it again.
        lose_a_purge::lose_a_purge(&n.engine, &word_kept(&row1), true).await;
        n.engine.withdrawal_sweep().await.expect("sweep");
        assert!(scan.count(mark1.as_bytes()).await.1 > 0, "kept again");
        let dir = n.engine.federation_directory();
        let word = dir.purge_execution(&word_kept(&row1)).await.expect("read");
        assert!(word.is_some(), "and noted again");
    }
    // d2 is removed from the list by a landed eviction.
    let at = now_ms() + 5_000;
    let evict = sign(
        &a,
        &evict_device(
            &a.pen,
            &Eviction {
                placement: GrantPlacement::SelfScope,
                identity_key_id: &a.pen.iss,
                occurrence_key_id: &d2.pen.iss,
                author: None,
                for_key_id: None,
                revoked_at_ms: at,
                effective_at_ms: at,
                head: &prop.0,
                further_heads: &[],
                cites: &[head.0, yes_id.0],
                trusted_through: &[],
                asserted_at_ms: at,
            },
        )
        .unwrap(),
    )
    .await;
    let ev = put_all(&both, &evict).await;
    let no_more = vote(&a, &b, ev).await;
    put_all(&both, &no_more).await;
    assert!(!list().await.contains(&d2.pen.iss), "d2 is off the list");
    // The sweep and a new report of the same keys do not decide it again.
    n.engine
        .set_local_device_keys([d2.pen.iss.clone()].into_iter().collect())
        .await
        .expect("keys told again");
    assert!(
        scan.count(mark1.as_bytes()).await.1 > 0,
        "the copy kept earlier stays after the removal"
    );
    if lost {
        // Now nothing says any more that this copy was kept, and the device is no more on the list.
        if !twice {
            lose_a_purge::lose_a_purge(&n.engine, &word_kept(&row1), true).await;
        }
        let kept = || async { scan.count(mark1.as_bytes()).await.1 };
        #[cfg(feature = "ceg-under-test")]
        {
            // The store knows that it lost something. So it does not cut the person's own words: it waits for their answer.
            n = person(0xB4, m).await; // the node goes down
            assert!(n.engine.own_copies_waiting().await.is_ok());
            use ciris_persist::store::ceg::for_tests::{lose_fact, say_facts_were_lost};
            if twice {
                // the word itself goes, and nobody knows its name
                let word = hex::decode(word_kept(&row1)).expect("hex");
                assert!(lose_fact(&folder, &word).expect("lost") > 0);
            } else {
                say_facts_were_lost(&folder).expect("said");
            }
            n = person(0xB4, dsn_n).await;
            let keys = [d2.pen.iss.clone()].into_iter().collect();
            let swept = n.engine.set_local_device_keys(keys).await;
            assert!(swept.expect("the sweep").failed > 0);
            assert!(kept().await > 0, "not cut on a word that may be lost");
            let ciris_persist::BackendDispatch::Ceg(ceg) = n.engine.backend() else {
                panic!("the CEG store")
            };
            let ask = || async { ceg.words_to_ask().await.expect("the list") };
            assert_eq!(
                ask().await.iter().map(|w| w.row).collect::<Vec<_>>(),
                [row1.0]
            );
            // What is withdrawn after the loss is cut as ever, for no word about it can be lost: at once, and over a start.
            let later = "WITHDRAWN-AFTER-THE-LOSS";
            for over_a_start in [false, true] {
                if over_a_start {
                    // the keys are not told yet, so the withdrawal waits
                    _ = std::mem::replace(&mut n, person(0xB4, m).await);
                    n = person(0xB4, dsn_n).await;
                }
                let (fa, chat, head, _) =
                    chat_in_room(&a, &a, later, 30 + u8::from(over_a_start)).await;
                let w = withdraw_chat(&a, &chat, &head).await;
                for st in [&fa, &chat, &w] {
                    put_all(&[&n.engine], st).await;
                }
                if over_a_start {
                    assert_eq!(scan.count(later.as_bytes()).await.1, 1);
                    _ = std::mem::replace(&mut n, person(0xB4, m).await);
                    n = person(0xB4, dsn_n).await;
                    let keys = [d2.pen.iss.clone()].into_iter().collect();
                    let swept = n.engine.set_local_device_keys(keys).await;
                    assert!(swept.expect("the sweep").failed > 0, "the first one waits");
                }
                assert_eq!(scan.count(later.as_bytes()).await.1, 0, "{over_a_start}");
                assert!(kept().await > 0);
            }
            let ciris_persist::BackendDispatch::Ceg(ceg) = n.engine.backend() else {
                panic!("the CEG store")
            };
            let ask = || async { ceg.words_to_ask().await.expect("the list") };
            assert_eq!(ask().await.len(), 1);
            // The person says it again, and that ends it.
            let said = n.engine.own_copy_answer(&[row1], Answer::Keep).await;
            assert_eq!(said.expect("the answer").answered, 1);
            assert!(ask().await.is_empty());
            let swept = n.engine.withdrawal_sweep().await.expect("sweep");
            assert_eq!(swept.failed, 0, "{swept:?}");
            assert!(kept().await > 0, "the person said keep");
        }
        #[cfg(not(feature = "ceg-under-test"))]
        {
            // SQLite does not know that something is missing: it cuts the person's own words, for good.
            assert!(kept().await > 0);
            n.engine.withdrawal_sweep().await.expect("sweep");
            assert_eq!(kept().await, 0, "cut");
        }
        return;
    }
    // A row withdrawn after the removal: d2 is an ordinary holder, so it is cut.
    let mark2 = "REMOVAL-CUT-MARK";
    let (fa2, chat2, head2, _) = chat_in_room(&a, &a, mark2, 22).await;
    let w2 = withdraw_chat(&a, &chat2, &head2).await;
    for st in [&fa2, &chat2] {
        put_all(&[&n.engine], st).await;
    }
    assert!(
        scan.count(mark2.as_bytes()).await.1 > 0,
        "the second row is held"
    );
    put_all(&[&n.engine], &w2).await;
    assert_eq!(
        scan.count(mark2.as_bytes()).await.1,
        0,
        "withdrawn after the removal: cut at once"
    );
    // The person decides about the copy kept earlier.
    let done = n
        .engine
        .own_copy_answer(&[row1], Answer::Delete)
        .await
        .expect("the person's answer");
    assert_eq!(done.answered, 1, "{done:?}");
    assert_eq!(
        scan.count(mark1.as_bytes()).await.1,
        0,
        "the person said delete: gone"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_device_keeps_what_it_kept_until_the_person_decides_on_sqlite() {
    let home = tempfile::tempdir().expect("home");
    body(
        &format!("sqlite:///{}", home.path().join("other.db").display()),
        Scan::Disk(home.path().to_path_buf()),
        false,
        false,
    )
    .await;
}

/// CIRISPersist#1389: what a lost record can cost a person. The word "keep" is in no statement.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_device_that_lost_the_word_keep() {
    // the second is for a store that knows that it lost something
    for twice in [false, true] {
        if twice && !cfg!(feature = "ceg-under-test") {
            continue;
        }
        let home = tempfile::tempdir().expect("home");
        let dsn = format!("sqlite:///{}", home.path().join("other.db").display());
        let scan = Scan::Disk(home.path().to_path_buf());
        body(&dsn, scan, true, twice).await;
    }
}
