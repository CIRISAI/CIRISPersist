//! **A halt has to arrive, whatever this device's own records look like** (CIRISPersist#1389, `design/ceg-store/step2/CUTS.md`). A node
//! that holds a halt already has its own records damaged, and then another holder's halt comes in: it is kept, it latches, and where the
//! record of the halts could not be read, a halt stands for it until the host says otherwise.
#![cfg(feature = "ceg-under-test")]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::federation::edition2::fixture_genesis::{
    bundle_v2, install_ceremony_v2, mock_attestation_root_der, recover_v2, FAMILY_KEY_ID,
    HOLDER_SEEDS,
};
use ciris_persist::federation::edition2::genesis::add_test_attestation_root;
use ciris_persist::federation::edition2::halt::{
    checkpoint_fuse, halt_in_force, put_accord_row, HaltInForce, FAMILY_CONSTITUTIONAL,
    FAMILY_LIFECYCLE,
};
use ciris_persist::federation::edition2::ingest::{put_statement, INGEST_TIER};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::signing::LocalSigner;
use ciris_persist::store::ceg::for_tests::{disk_gives_an_error, disk_gives_errors};
use ciris_persist::store::ceg::{CegBackend, Errs, Signal, UNREADABLE_HALTS};
use ciris_persist::{BackendDispatch, Engine};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::{row_ref, sign_row_statement};
use ed25519_dalek::SigningKey;
use sha2::Digest as _;
use std::collections::BTreeMap;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

async fn open(path: &Path) -> Engine {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    add_test_attestation_root(mock_attestation_root_der());
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[0xC9; 32], "halt-arrives").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0xC9; 32]),
        "halt-arrives".into(),
        Some(Arc::new(mldsa)),
        Some("halt-arrives".into()),
    ));
    Engine::with_signer_test_genesis(signer, &format!("ceg://{}", path.display()))
        .await
        .expect("open")
}

fn ceg(e: &Engine) -> &CegBackend {
    match e.backend() {
        BackendDispatch::Ceg(b) => b,
        _ => panic!("the new store"),
    }
}

/// A halt of this holder, the `n`th.
fn halt(holder: usize, n: usize) -> Vec<u8> {
    let t = |s: &str| Value::Text(s.into());
    let (s, at) = (bundle_v2(), chrono::Utc::now().timestamp_millis() as u64);
    let mut nonce = vec![7; 32];
    nonce[..8].copy_from_slice(&(n as u64).to_be_bytes());
    let mut m = vec![
        (t("accord_root"), t(FAMILY_KEY_ID)),
        (t("asserted_at"), Value::Uint(at)),
        (t("author"), t(s.holder_identity_ref(holder))),
        (t("invocation_id"), t(&format!("halt-arrives-{n}"))),
        (t("nonce"), Value::Bytes(nonce)),
        (t("valid_until"), Value::Uint(at + 3_600_000)),
    ];
    m.sort_by_key(|(k, _)| cde::encode(k));
    let (key, iss) = (s.holder_key(holder), s.holder_identity_ref(holder));
    let (sub, family) = (FAMILY_KEY_ID, FAMILY_CONSTITUTIONAL);
    let m = Value::Map(m);
    sign_row_statement(&key, iss, sub, "scores", family, &m, vec![]).unwrap()
}

/// One wrong bit in a fact, in each file that has it: where they are.
async fn damage(e: &Engine, space: &str, key: &[u8]) -> Vec<(PathBuf, u64, u8)> {
    let t = ceg(e).for_tests();
    let value = t.fact(space, key).await.unwrap().expect("a fact");
    let mut hit = vec![];
    // a fact without a value has its key alone, which is taken as gone then, and not as damaged
    if value.is_empty() {
        return hit;
    }
    for file in std::fs::read_dir(t.folder()).unwrap() {
        let file = file.unwrap();
        if !file.file_name().to_string_lossy().starts_with("own-") {
            continue;
        }
        let bytes = std::fs::read(file.path()).unwrap();
        // the key stands before its value, filled up with zeros; a value alone can be in many facts
        let behind_its_key = |at: usize| (0..8).any(|n| bytes[..at - n.min(at)].ends_with(key));
        for at in 0..bytes.len().saturating_sub(value.len()) {
            if bytes[at..].starts_with(&value) && behind_its_key(at) {
                let at = at + value.len() / 2;
                hit.push((file.path(), at as u64, bytes[at]));
            }
        }
    }
    for (file, at, byte) in &hit {
        write(file, *at, byte ^ 1);
    }
    hit
}

fn write(file: &Path, at: u64, byte: u8) {
    let mut file = std::fs::OpenOptions::new().write(true).open(file).unwrap();
    file.seek(SeekFrom::Start(at)).unwrap();
    file.write_all(&[byte]).unwrap();
}

/// The voice of a holder that confirms this halt (`confirmed`), or lifts it (`active`).
fn voice(holder: usize, leaf: &str, halt: &RowId) -> Vec<u8> {
    let t = |s: &str| Value::Text(s.into());
    let map = |mut m: Vec<(Value, Value)>| {
        m.sort_by_key(|(k, _)| cde::encode(k));
        Value::Map(m)
    };
    // every holder says the same row
    static AT: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    let at = *AT.get_or_init(|| chrono::Utc::now().timestamp_millis() as u64);
    let s = bundle_v2();
    let refs = map(vec![
        (t("head"), row_ref(&s.object_id)),
        (t("target"), row_ref(&halt.0)),
    ]);
    let m = map(vec![
        (t("refs"), refs),
        (t("dimension"), t(&format!("accord:lifecycle:{leaf}:v1"))),
        (t("accord_root"), t(FAMILY_KEY_ID)),
        (t("invocation_id"), t(leaf)),
        (t("nonce"), Value::Bytes(vec![9; 32])),
        (t("asserted_at"), Value::Uint(at)),
        (t("valid_until"), Value::Uint(at + 3_600_000)),
    ]);
    let (key, iss) = (s.holder_key(holder), s.holder_identity_ref(holder));
    let (sub, family) = (FAMILY_KEY_ID, FAMILY_LIFECYCLE);
    sign_row_statement(&key, iss, sub, "scores", family, &m, vec![]).unwrap()
}

fn row(statement: &[u8]) -> RowId {
    RowId::of_statement(statement).unwrap()
}

/// By which door a row of the accord comes.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Door {
    Accord,
    Statement,
}

const DOORS: [Door; 2] = [Door::Accord, Door::Statement];

async fn put(e: &Engine, door: Door, statement: &[u8]) -> Result<(), String> {
    let d = e.federation_directory();
    let d = d.as_ref();
    let said = match door {
        Door::Accord => put_accord_row(d, statement).await.map(|_| ()),
        Door::Statement => put_statement(d, statement, None, INGEST_TIER)
            .await
            .map(|_| ()),
    };
    said.map_err(|e| e.to_string())
}

async fn asked(e: &Engine) -> Result<Option<HaltInForce>, String> {
    let d = e.federation_directory();
    let said = halt_in_force(d.as_ref(), FAMILY_KEY_ID, chrono::Utc::now()).await;
    said.map_err(|e| e.to_string())
}

/// What became of a halt: what its door said, whether it is held, whether a halt stands, and whether this one is written down.
type Became = (Result<(), String>, bool, Result<bool, String>, bool);

async fn comes(e: &Engine, door: Door, statement: &[u8]) -> Became {
    let (d, row) = (e.federation_directory(), row(statement));
    let said = put(e, door, statement).await;
    let held = !d.edition2_voices(&row).await.unwrap().is_empty();
    let stands = asked(e).await.map(|h| h.is_some());
    let latch = d.get_halt_latch(FAMILY_KEY_ID).await.ok().flatten();
    let noted = latch.is_some_and(|l| noted(&l, &row));
    (said, held, stands, noted)
}

/// Whether the latch has this halt. 63.8.0 writes a row as a list of numbers, 63.9.0 in hex.
fn noted(latch: &str, row: &RowId) -> bool {
    let numbers = serde_json::to_string(&row.0).unwrap();
    latch.contains(&numbers) || latch.contains(&row.hex())
}

fn kept() -> Became {
    (Ok(()), true, Ok(true), true)
}

fn copies() -> [Vec<u8>; 2] {
    let first = sha2::Sha256::digest(FAMILY_KEY_ID).to_vec();
    let second = [&first[..], &[2]].concat();
    [first, second]
}

/// The signals of this kind that were sent since the open.
fn signals(e: &Engine) -> usize {
    let mut signals = e.store_signals().expect("this backend has signals");
    let accord: [u8; 32] = sha2::Sha256::digest(FAMILY_KEY_ID).into();
    std::iter::from_fn(|| signals.try_recv().ok())
        .filter(|s| *s == Signal::HaltRecordDamaged { accord })
        .count()
}

/// The news of this open tells of the record. `None`: it does not. Else whether it is written anew.
fn told(e: &Engine) -> Option<bool> {
    let news = e.store_news().expect("this backend has news");
    let told = &news.halt_records_damaged;
    assert_eq!(told.len(), signals(e).min(told.len()), "a signal for each");
    let one = told.first()?;
    assert_eq!((told.len(), &one.accord[..]), (1, FAMILY_KEY_ID));
    assert_eq!(one.name, UNREADABLE_HALTS);
    assert!(one.lost.contains("which halts had latched") && !news.is_well());
    Some(one.written_anew)
}

/// A halt stands for the record: it has a name, no row and no end.
fn stands_for_the_record(h: &Option<HaltInForce>) -> bool {
    h.as_ref().is_some_and(|h| {
        h.halt_id == UNREADABLE_HALTS && h.halt_row.is_none() && h.remaining_ms.is_none()
    })
}

/// The rows that stand.
fn standing(h: &Option<HaltInForce>) -> Vec<RowId> {
    let mut rows = h.as_ref().map_or(vec![], |h| h.standing.clone());
    rows.sort();
    rows
}

fn sorted<const N: usize>(mut rows: [RowId; N]) -> Vec<RowId> {
    rows.sort();
    rows.into()
}

async fn the_host_ends_it(e: &Engine) {
    let d = e.federation_directory();
    d.clear_active_halt(FAMILY_KEY_ID, UNREADABLE_HALTS)
        .await
        .expect("cleared");
}

/// Each record of the device is damaged, one at a time, and a halt comes by either door. The node has a halt, a confirmation that is
/// short of its count, one that counted, a later bundle and keys of its own.
///
/// Which kinds of records a halt's way reads was watched once: FOLD, HALTS, and in a store that lost facts PURGE_NOTICES.
#[tokio::test(flavor = "multi_thread")]
async fn with_any_one_record_damaged() {
    let tried = each_record(false).await;
    assert_eq!(tried["HALTS"], 4, "both copies, by both doors");
    assert!(tried["FOLD"] >= 8, "{tried:?}");
}

/// The same in a store that knows it lost facts.
#[tokio::test(flavor = "multi_thread")]
async fn with_any_one_record_damaged_where_others_are_lost() {
    let tried = each_record(true).await;
    assert_eq!((tried["HALTS"], tried["PURGE_NOTICES"]), (4, 2));
}

async fn each_record(lost: bool) -> BTreeMap<&'static str, usize> {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("node");
    let mut e = open(&path).await;
    let mut n = 0;
    let mut next = |holder| {
        n += 1;
        halt(holder, n)
    };
    let (one, two) = (next(0), next(2));
    assert_eq!(comes(&e, Door::Accord, &one).await, kept());
    assert_eq!(comes(&e, Door::Accord, &two).await, kept());
    for holder in [1, 2] {
        let said = put(&e, Door::Accord, &voice(holder, "confirmed", &row(&one))).await;
        said.expect("a confirmation");
    }
    put(&e, Door::Accord, &voice(1, "active", &row(&two)))
        .await
        .expect("a lift that is short");
    let d = e.federation_directory();
    let later = recover_v2(bundle_v2(), HOLDER_SEEDS[0]);
    install_ceremony_v2(d.as_ref(), &later)
        .await
        .expect("the later bundle");
    e.local_identity_aggregate(None, None).await.expect("keys");
    drop(d);
    if lost {
        drop(e);
        ciris_persist::store::ceg::for_tests::say_facts_were_lost(&path).unwrap();
        e = open(&path).await;
    }

    let t = ceg(&e).for_tests();
    let (mut tried, mut wrong) = (BTreeMap::new(), vec![]);
    let facts = t.counts().await.unwrap().facts;
    for space in facts.into_keys() {
        for key in t.fact_keys(space).await.unwrap() {
            for door in DOORS {
                let Ok(Some(_)) = t.fact(space, &key).await else {
                    continue;
                };
                let hit = damage(&e, space, &key).await;
                if t.fact(space, &key).await.is_ok() {
                    // it has no value, or the store has it in memory: not one of those that are asked for here
                    assert!(hit.is_empty(), "{space}: it was hit and is still read");
                    continue;
                }
                *tried.entry(space).or_insert(0) += 1;
                let got = comes(&e, door, &next(1)).await;
                if got != kept() {
                    wrong.push((space, door, got));
                }
                assert_eq!(told(&e), None, "one copy is enough");
                for (file, at, byte) in hit {
                    write(&file, at, byte);
                }
            }
        }
    }
    println!("lost {lost}: {tried:?}");
    for w in &wrong {
        println!("{w:?}");
    }
    assert!(wrong.is_empty(), "{} of {tried:?}", wrong.len());
    tried
}

/// A node on which the first holder's halt stands.
async fn halted(path: &Path) -> (Engine, RowId) {
    let e = open(path).await;
    let first = halt(0, 1);
    assert_eq!(comes(&e, Door::Accord, &first).await, kept());
    assert_eq!(told(&e), None);
    (e, row(&first))
}

async fn damage_both(e: &Engine) {
    for key in copies() {
        assert_eq!(damage(e, "HALTS", &key).await.len(), 1);
        let t = ceg(e).for_tests();
        t.fact("HALTS", &key).await.expect_err("damaged");
    }
}

/// Neither copy can be read. A halt stands for the record, also before anything is written and after a start; what comes is kept and
/// latches; and only the host ends it.
#[tokio::test(flavor = "multi_thread")]
async fn with_both_copies_damaged() {
    for door in DOORS {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("node");
        let (e, first) = halted(&path).await;
        damage_both(&e).await;
        // between the damage and the next write
        let h = asked(&e).await.expect("an answer, not an error");
        assert!(stands_for_the_record(&h), "{h:?}");
        assert!(told(&e).is_some());
        assert_eq!(signals(&e), 1);
        let news = e.store_news().unwrap();
        let of = |read: &str| news.answers.iter().find(|a| a.read == read).unwrap();
        assert!(of("get_halt_latch").given > 0);
        assert_eq!(of("get_halt_latch").errs, Errs::LetsThrough);

        let second = halt(1, 2);
        assert_eq!(comes(&e, door, &second).await, kept(), "{door:?}");
        assert!(stands_for_the_record(&asked(&e).await.unwrap()));
        assert_eq!(told(&e), Some(true), "it is written anew");
        for key in copies() {
            let copy = ceg(&e).for_tests().fact("HALTS", &key).await;
            assert!(copy.expect("mended").is_some());
        }
        drop(e);

        let e = open(&path).await;
        assert!(stands_for_the_record(&asked(&e).await.unwrap()));
        assert_eq!(told(&e), Some(true), "it is told in every open");
        assert_eq!(signals(&e), 1);
        // no other name ends it
        let d = e.federation_directory();
        for other in [&first.hex()[..], ""] {
            d.clear_active_halt(FAMILY_KEY_ID, other).await.unwrap();
        }
        assert!(stands_for_the_record(&asked(&e).await.unwrap()));
        the_host_ends_it(&e).await;
        // what the statements tell of goes on standing, on the time that was counted since
        let h = asked(&e).await.unwrap();
        assert_eq!(standing(&h), sorted([first, row(&second)]));
        assert_eq!(told(&e), None);
        assert!(e.store_news().unwrap().damaged.is_empty());
        drop((d, e));
        let e = open(&path).await;
        let h = asked(&e).await.unwrap();
        assert_eq!(standing(&h), sorted([first, row(&second)]));
        assert_eq!(told(&e), None);
    }
}

/// One copy is damaged: nothing is lost, not even the time, and the next write mends it. The news has it at the first question.
#[tokio::test(flavor = "multi_thread")]
async fn with_one_copy_damaged() {
    for (n, key) in copies().into_iter().enumerate() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("node");
        let (e, first) = halted(&path).await;
        let d = e.federation_directory();
        let latch = d.get_halt_latch(FAMILY_KEY_ID).await.unwrap();
        damage(&e, "HALTS", &key).await;
        assert_eq!(d.get_halt_latch(FAMILY_KEY_ID).await.unwrap(), latch);
        let named = d.get_active_halt(FAMILY_KEY_ID).await.unwrap().unwrap();
        assert_eq!(named.active_halt_id, first.hex());
        assert_eq!(standing(&asked(&e).await.unwrap()), [first]);
        assert_eq!(told(&e), None);
        let damaged = e.store_news().unwrap().damaged;
        assert_eq!((damaged.len(), damaged[0].kind), (1, "HALTS"), "copy {n}");
        assert_eq!(damaged[0].keys, std::slice::from_ref(&key));

        let second = halt(1, 2);
        assert_eq!(comes(&e, Door::Statement, &second).await, kept());
        assert_eq!(asked(&e).await.unwrap().unwrap().standing[0], first);
        assert!(e.store_news().unwrap().damaged.is_empty(), "mended");
        let copies = copies().map(|key| (key, &e));
        let mut texts = vec![];
        for (key, e) in copies {
            texts.push(ceg(e).for_tests().fact("HALTS", &key).await.unwrap());
        }
        assert!(texts[0].is_some() && texts[0] == texts[1]);
    }
}

/// A lift comes on a damaged record: it is kept and ends the halt that it names. The halt that stands for the record stays until the host
/// ends it, and then none stands.
#[tokio::test(flavor = "multi_thread")]
async fn a_lift_with_both_copies_damaged() {
    for door in DOORS {
        let folder = tempfile::tempdir().unwrap();
        let (e, first) = halted(&folder.path().join("node")).await;
        damage_both(&e).await;
        for holder in [1, 2] {
            let said = put(&e, door, &voice(holder, "active", &first)).await;
            said.expect("kept");
        }
        let h = asked(&e).await.unwrap();
        assert!(stands_for_the_record(&h), "{door:?}: {h:?}");
        assert!(told(&e).is_some());
        the_host_ends_it(&e).await;
        assert_eq!(asked(&e).await.unwrap(), None, "{door:?}");
        assert_eq!(told(&e), None);
    }
}

/// **The halt that only the record told of**: a later bundle has taken the seat of its holder, and the record that it was judged is gone, as
/// it is for a halt that came by the door of statements in 63.9.0. The node does not go on by itself. When the host ends the halt that
/// stands for the record, no other is left, and `halts_not_applied` names this one: that is what the host is to look at first.
#[tokio::test(flavor = "multi_thread")]
async fn a_halt_that_only_the_record_told_of() {
    let folder = tempfile::tempdir().unwrap();
    let (e, first) = halted(&folder.path().join("node")).await;
    let d = e.federation_directory();
    let later = recover_v2(bundle_v2(), HOLDER_SEEDS[0]);
    install_ceremony_v2(d.as_ref(), &later)
        .await
        .expect("the later bundle");
    let tests = ceg(&e).for_tests();
    tests.delete_fact("FOLD", &first.0).await.unwrap();
    assert_eq!(
        standing(&asked(&e).await.unwrap()),
        [first],
        "by the record"
    );
    damage_both(&e).await;
    assert!(stands_for_the_record(&asked(&e).await.unwrap()));
    // the holder who still has the seat halts too, and that is written down beside it
    let second = halt(1, 2);
    assert_eq!(comes(&e, Door::Statement, &second).await, kept());
    assert!(stands_for_the_record(&asked(&e).await.unwrap()));
    let left = ceg(&e).halts_not_applied().await.unwrap();
    assert_eq!((left.len(), left[0].row), (1, first.0));
    // now the new record alone tells of the second one too: the host ends the other and keeps this
    let last = recover_v2(&later, HOLDER_SEEDS[1]);
    install_ceremony_v2(d.as_ref(), &last)
        .await
        .expect("one more bundle");
    tests.delete_fact("FOLD", &row(&second).0).await.unwrap();
    the_host_ends_it(&e).await;
    assert_eq!(standing(&asked(&e).await.unwrap()), [row(&second)]);
}

/// The end of the log of facts is torn off, or the record is gone without a trace in a store that knows it lost facts. What comes is kept
/// and latches. A record that is gone cannot say that it was there, so no halt stands for it.
///
/// The store knows how far it had confirmed its log, so it cuts nothing off: what is whole before the tear is read, and what the index
/// names behind it is damaged. So it depends on how much is torn: the store's own last note, then the second copy, then both.
#[tokio::test(flavor = "multi_thread")]
async fn with_a_torn_or_lost_record() {
    for (torn, copies_lost) in [(Some(1), 0), (Some(400), 1), (Some(1200), 2), (None, 0)] {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("node");
        let (e, first) = halted(&path).await;
        if torn.is_none() {
            for key in copies() {
                let t = ceg(&e).for_tests();
                t.delete_fact("HALTS", &key).await.unwrap();
            }
        }
        drop(e);
        if let Some(bytes) = torn {
            let files = std::fs::read_dir(&path).unwrap();
            let own = files.map(|f| f.unwrap().path());
            let mut own: Vec<_> = own
                .filter(|f| f.file_name().unwrap().to_string_lossy().starts_with("own-"))
                .collect();
            own.sort();
            let last = own.pop().unwrap();
            // the file may be longer than what is written in it
            let text = std::fs::read(&last).unwrap();
            let end = text.iter().rposition(|b| *b != 0).unwrap() + 1;
            let file = std::fs::OpenOptions::new().write(true).open(&last).unwrap();
            file.set_len((end - bytes) as u64).unwrap();
        } else {
            ciris_persist::store::ceg::for_tests::say_facts_were_lost(&path).unwrap();
        }
        // below the start, which writes a missing copy anew
        let below = CegBackend::open(&path).await.unwrap();
        let lost = below.everything_lost().await.unwrap();
        drop(below);
        let e = open(&path).await;
        let after = e.everything_lost().await.unwrap().unwrap().facts;
        assert_eq!(after, [], "{torn:?}: the start has written both anew");
        let kinds: Vec<_> = lost.facts.iter().map(|f| f.0).collect();
        assert_eq!(kinds, vec!["HALTS"; copies_lost], "{torn:?}: {lost:?}");
        assert_eq!(lost.places.is_empty(), torn.is_none(), "{torn:?}: {lost:?}");
        let second = halt(1, 2);
        assert_eq!(
            comes(&e, Door::Statement, &second).await,
            kept(),
            "{torn:?}"
        );
        let h = asked(&e).await.unwrap();
        // one copy is enough. What is gone without a trace counts as never written
        let none_is_left = copies_lost == 2;
        assert_eq!(stands_for_the_record(&h), none_is_left, "{torn:?}");
        assert_eq!(told(&e), none_is_left.then_some(true), "{torn:?}");
        if none_is_left {
            the_host_ends_it(&e).await;
        }
        let h = asked(&e).await.unwrap();
        assert_eq!(standing(&h), sorted([first, row(&second)]), "{torn:?}");
        let lost = e.store_news().unwrap().records_lost;
        assert_eq!(lost, torn.is_none(), "{torn:?}: else each has its name");
    }
}

/// A copy that is older than the other does not answer: what an index that was made again can find where the head of the newest cannot
/// be read. Whichever of the two it is.
#[tokio::test(flavor = "multi_thread")]
async fn the_newer_copy_answers() {
    for old in copies() {
        let folder = tempfile::tempdir().unwrap();
        let (e, first) = halted(&folder.path().join("node")).await;
        let tests = ceg(&e).for_tests();
        let before = tests.fact("HALTS", &old).await.unwrap().unwrap();
        let statement = halt(1, 2);
        let second = row(&statement);
        assert_eq!(comes(&e, Door::Accord, &statement).await, kept());
        tests.put_fact("HALTS", &old, &before).await.unwrap();
        let [one, two] = copies();
        let two = tests.fact("HALTS", &two).await.unwrap();
        assert_ne!(tests.fact("HALTS", &one).await.unwrap(), two, "one is old");
        let d = e.federation_directory();
        let latch = d.get_halt_latch(FAMILY_KEY_ID).await.unwrap().unwrap();
        assert!(noted(&latch, &first) && noted(&latch, &second));
    }
}

/// The news of the disk's errors for the record: how many accords, each with a signal.
fn not_read(e: &Engine) -> usize {
    let news = e.store_news().unwrap().halt_records_not_read;
    assert!(news
        .iter()
        .all(|r| r.accord == FAMILY_KEY_ID && r.times > 0));
    let mut signals = e.store_signals().unwrap();
    let accord: [u8; 32] = sha2::Sha256::digest(FAMILY_KEY_ID).into();
    let sent = std::iter::from_fn(|| signals.try_recv().ok())
        .filter(|s| *s == Signal::HaltRecordNotRead { accord })
        .count();
    assert_eq!(sent, news.len());
    sent
}

/// **The disk gives an error for both copies, and then it does not any more.** In between a halt stands, what comes is kept, and nothing is
/// written of the record. After it the halts are as they were, with their time, and nobody has to end anything.
#[tokio::test(flavor = "multi_thread")]
async fn with_an_error_of_the_disk_that_passes() {
    for door in DOORS {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("node");
        let (e, first) = halted(&path).await;
        let d = e.federation_directory();
        let record = || async {
            let t = ceg(&e).for_tests();
            let [one, two] = copies();
            let copies = [t.fact("HALTS", &one).await, t.fact("HALTS", &two).await];
            copies.map(|c| c.unwrap().unwrap())
        };
        let before = record().await;
        disk_gives_an_error(&path, "HALTS", true);
        assert!(stands_for_the_record(&asked(&e).await.unwrap()));
        assert_eq!((not_read(&e), told(&e)), (1, None));
        assert!(!e.store_news().unwrap().is_well());
        // it answers the same, and it writes nothing
        let h = checkpoint_fuse(d.as_ref(), FAMILY_KEY_ID).await.unwrap();
        assert!(stands_for_the_record(&h));
        let second = halt(1, 2);
        let got = comes(&e, door, &second).await;
        assert_eq!(got, (Ok(()), true, Ok(true), false), "{door:?}");
        // a host's own word is not taken as if it were written, nor what it ends
        let own = d.set_active_halt(FAMILY_KEY_ID, "a host's", None).await;
        own.expect_err("the record cannot be read");
        let end = d.clear_active_halt(FAMILY_KEY_ID, UNREADABLE_HALTS).await;
        end.expect_err("nor ended");
        disk_gives_an_error(&path, "HALTS", false);
        assert_eq!(record().await, before, "nothing is written because of it");

        let h = asked(&e).await.unwrap();
        assert_eq!(standing(&h), sorted([first, row(&second)]), "{door:?}");
        let h = h.unwrap();
        assert_eq!(h.standing[0], first, "it latched first, and is not anew");
        assert!(h.halt_row.is_some() && h.remaining_ms.is_some());
        assert_eq!((not_read(&e), told(&e)), (1, None), "it is told once");
        drop((d, e));
        let e = open(&path).await;
        let h = asked(&e).await.unwrap();
        assert_eq!(standing(&h), sorted([first, row(&second)]));
        assert_eq!((not_read(&e), told(&e)), (0, None));
    }
}

/// The error passes between a door's question and its write. The door had no latch, so its own would lack what is in the record: it is not
/// written, whichever name comes with it.
#[tokio::test(flavor = "multi_thread")]
async fn with_an_error_of_the_disk_that_passes_in_between() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("node");
    let (e, first) = halted(&path).await;
    let d = e.federation_directory();
    let latch = d.get_halt_latch(FAMILY_KEY_ID).await.unwrap();
    let write = |name: String| {
        let d = d.clone();
        async move { d.set_active_halt(FAMILY_KEY_ID, &name, Some("{}")).await }
    };
    for name in [UNREADABLE_HALTS.to_owned(), first.hex()] {
        disk_gives_an_error(&path, "HALTS", true);
        assert_eq!(d.get_halt_latch(FAMILY_KEY_ID).await.unwrap(), None);
        disk_gives_an_error(&path, "HALTS", false);
        assert_eq!(write(name.clone()).await.is_ok(), name == UNREADABLE_HALTS);
        let now = d.get_halt_latch(FAMILY_KEY_ID).await.unwrap();
        assert_eq!(now, latch, "{name}");
        assert_eq!(standing(&asked(&e).await.unwrap()), [first]);
    }
    // who has asked again can write
    write(first.hex()).await.expect("written");
    let now = d.get_halt_latch(FAMILY_KEY_ID).await.unwrap();
    assert_eq!(now.as_deref(), Some("{}"));
}

/// The error is still there at the next open: then it counts as damage that stays, the record is written anew with the name, and the host
/// ends it. If it passes before anything is written, the record is as it was.
#[tokio::test(flavor = "multi_thread")]
async fn with_an_error_of_the_disk_that_stays() {
    for passes in [false, true] {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("node");
        let (e, first) = halted(&path).await;
        disk_gives_an_error(&path, "HALTS", true);
        assert!(stands_for_the_record(&asked(&e).await.unwrap()));
        assert_eq!(told(&e), None);
        drop(e);
        // the store opens first, by itself: from 63.9.0 on this scene's start puts its bundle and with it asks for the halts
        let opened = CegBackend::open(&path).await.expect("open");
        if passes {
            disk_gives_an_error(&path, "HALTS", false);
        }
        let e = open(&path).await;
        drop(opened);
        let second = halt(1, 2);
        // this test's disk gives the error for what is written anew, too, so the note is seen only behind it
        let got = comes(&e, Door::Statement, &second).await;
        assert_eq!(got, (Ok(()), true, Ok(true), passes));
        disk_gives_an_error(&path, "HALTS", false);
        let d = e.federation_directory();
        let latch = d.get_halt_latch(FAMILY_KEY_ID).await.unwrap();
        assert!(noted(&latch.expect("written"), &row(&second)));
        let h = asked(&e).await.unwrap();
        assert_eq!(stands_for_the_record(&h), !passes);
        assert_eq!(told(&e), (!passes).then_some(true));
        if !passes {
            the_host_ends_it(&e).await;
        }
        let h = asked(&e).await.unwrap();
        assert_eq!(standing(&h), sorted([first, row(&second)]));
    }
}

/// The disk gives an error for the records of what was judged: a halt is taken in all the same. Only the accord's door reads such a record,
/// and the errors are met there. When the same halt comes once more by that door, the call is refused, and the halt stands and is written down as
/// before.
#[tokio::test(flavor = "multi_thread")]
async fn with_an_error_of_the_disk_for_what_was_judged() {
    const MANY: usize = 1_000;
    for door in DOORS {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("node");
        let (e, first) = halted(&path).await;
        let second = halt(1, 2);
        disk_gives_errors(&path, "FOLD", MANY);
        assert_eq!(comes(&e, door, &second).await, kept(), "{door:?}");
        let met = MANY - disk_gives_errors(&path, "FOLD", MANY);
        let (said, held, stands, noted) = comes(&e, door, &second).await;
        assert_eq!((held, stands, noted), (true, Ok(true), true), "{door:?}");
        let met_again = MANY - disk_gives_errors(&path, "FOLD", 0);
        if door == Door::Accord {
            assert!(met > 0 && met_again > 0, "errors met: {met}, {met_again}");
            assert!(said.unwrap_err().contains("the disk gives an error"));
        } else {
            assert_eq!((said, met, met_again), (Ok(()), 0, 0), "it reads none");
        }
        let h = asked(&e).await.unwrap();
        assert_eq!(standing(&h), sorted([first, row(&second)]), "{door:?}");
    }
}

/// A latch of a release before 63.9.0, in both of its forms, as a store has it that was moved here from SQLite. The first question writes it anew:
/// the halt goes on from its time, and the news does not call it new.
#[tokio::test(flavor = "multi_thread")]
async fn a_latch_of_an_earlier_release_has_no_new_halts() {
    for of_63_8 in [true, false] {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("node");
        let (e, first) = halted(&path).await;
        let gone = 5_000_000;
        let halt = serde_json::json!({"halt_id": "x", "halt_row": first.0, "elapsed_ms": gone,
            "received_wall_ms": 1_700_000_000_000_u64, "confirmed": false});
        let checkpoint = serde_json::json!({"monotonic_ms": 1, "boot": "00".repeat(16)});
        let latch = if of_63_8 {
            serde_json::json!({"halt": null, "halts": [{"halt": halt, "fuse_secs": 86_400}], "checkpoint": checkpoint})
        } else {
            serde_json::json!({"halt": halt, "checkpoint": checkpoint})
        };
        let d = e.federation_directory();
        d.set_active_halt(FAMILY_KEY_ID, &first.hex(), Some(&latch.to_string()))
            .await
            .unwrap();
        drop((d, e));
        let e = open(&path).await;
        let h = asked(&e).await.unwrap().expect("it stands");
        assert_eq!(h.standing, [first]);
        let left = h.remaining_ms.expect("a halt of one holder runs out");
        assert!(left <= 86_400_000 - gone, "{left} ms are left");
        let news = e.store_news().unwrap();
        assert_eq!(news.halts_in_force_anew, [], "63.8.0: {of_63_8}");
        let d = e.federation_directory();
        let now = d.get_halt_latch(FAMILY_KEY_ID).await.unwrap().unwrap();
        assert!(now.contains("latched"), "written anew: {now}");
    }
}

/// **The disk's error passes at any moment**: behind 1 read of a copy, behind 2, and so on, while two tasks ask at one time and a halt comes. So
/// one task can have asked during the error and the other behind it. Every halt stands, the first one with the time that it had, and nobody has to end
/// anything. Their order is not kept: the door that got no latch makes one in the order of the rows, and 63.9.0 then takes over what is written
/// down. So another halt can be the one that is named first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_an_error_of_the_disk_that_passes_at_any_moment() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("node");
    let (e, first) = halted(&path).await;
    // a time that nobody could count anew here
    let d = e.federation_directory();
    let had = 5_000_000;
    let latch = d.get_halt_latch(FAMILY_KEY_ID).await.unwrap().unwrap();
    let mut latch: serde_json::Value = serde_json::from_str(&latch).unwrap();
    latch["latched"][0]["elapsed_ms"] = had.into();
    latch["latched"][0]["seen"] = serde_json::json!([]);
    d.set_active_halt(FAMILY_KEY_ID, &first.hex(), Some(&latch.to_string()))
        .await
        .unwrap();
    let mut rows = vec![first];
    let mut in_the_middle = 0;
    for n in 0..60 {
        let statement = halt(1 + n % 2, 100 + n);
        rows.push(row(&statement));
        disk_gives_errors(&path, "HALTS", n % 30);
        let (one, two, came) = tokio::join!(
            asked(&e),
            checkpoint_fuse(d.as_ref(), FAMILY_KEY_ID),
            put(&e, DOORS[n / 30], &statement)
        );
        assert!(one.unwrap().is_some() && two.unwrap().is_some(), "{n}");
        came.unwrap_or_else(|e| panic!("{n}: {e}"));
        // all of the errors were met, so what was read later in this round was read whole
        let left = disk_gives_errors(&path, "HALTS", 0);
        in_the_middle += usize::from(n % 30 > 0 && left == 0);
        let h = asked(&e).await.unwrap().unwrap();
        let mut all = rows.clone();
        all.sort();
        assert_eq!(standing(&Some(h)), all, "{n}");
        let latch = d.get_halt_latch(FAMILY_KEY_ID).await.unwrap().unwrap();
        let latch: serde_json::Value = serde_json::from_str(&latch).unwrap();
        let latched = latch["latched"].as_array().unwrap();
        let note = latched.iter().find(|l| l["halt"] == first.hex());
        let elapsed = note.unwrap()["elapsed_ms"].as_u64().unwrap();
        assert!(elapsed >= had, "{n}: {elapsed}");
        assert_eq!(told(&e), None, "{n}: no name is written down");
    }
    assert_eq!(not_read(&e), 1);
    let met = e.store_news().unwrap().halt_records_not_read[0].times;
    assert!(
        met > 200 && in_the_middle >= 40,
        "{met} looks met an error; in {in_the_middle} of 60 rounds it passed in the middle"
    );

    // The one that is named first may be another than before. Whoever ends it finds the node still halted by the others.
    let named = asked(&e).await.unwrap().unwrap().standing[0];
    for holder in [1, 2] {
        let lift = put(&e, Door::Accord, &voice(holder, "active", &named)).await;
        lift.expect("a lift");
    }
    let h = asked(&e).await.unwrap();
    rows.retain(|r| *r != named);
    rows.sort();
    assert_eq!(standing(&h), rows);
    // and a host that clears the name alone ends nothing that is held
    let next = h.unwrap().halt_id;
    d.clear_active_halt(FAMILY_KEY_ID, &next).await.unwrap();
    assert_eq!(standing(&asked(&e).await.unwrap()), rows);
}
