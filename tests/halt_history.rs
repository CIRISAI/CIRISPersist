//! **What `Engine::accord_history` says of a held halt that no latch has a record of** (CIRISPersist#1389,
//! `design/ceg-store/step2/CUTS.md`). Every question about the accord puts such a halt in force. Since 63.9.0 so does each door that keeps
//! a halt or a bundle, and with it the start, which puts its bundle: so it is done before the history is asked. On SQLite
//! and, with `ceg-under-test`, on the new store.
//!
//! It applies what the usual door would apply, and no more: a halt whose signer has a seat in the bundle in force, or one that
//! this node has a record of having judged. A halt whose signer has no seat any more, with that record gone, stays out.
#![cfg(all(feature = "sqlite", feature = "test-anchor"))]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::federation::edition2::fixture_genesis::{
    bundle_v2, install_ceremony_v2, mock_attestation_root_der, recover_v2, FAMILY_KEY_ID,
    HOLDER_SEEDS,
};
use ciris_persist::federation::edition2::genesis::add_test_attestation_root;
use ciris_persist::federation::edition2::halt::{
    halt_in_force, put_accord_row, FAMILY_CONSTITUTIONAL,
};
use ciris_persist::federation::edition2::ingest::{put_statement, INGEST_TIER};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ed25519_dalek::SigningKey;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

async fn open(path: &Path) -> Engine {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    add_test_attestation_root(mock_attestation_root_der());
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[0xC8; 32], "halt-history").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0xC8; 32]),
        "halt-history".into(),
        Some(Arc::new(mldsa)),
        Some("halt-history".into()),
    ));
    let address = match cfg!(feature = "ceg-under-test") {
        true => format!("ceg://{}", path.display()),
        false => format!("sqlite:///{}", path.display()),
    };
    Engine::with_signer_test_genesis(signer, &address)
        .await
        .expect("open")
}

/// The first holder's halt.
fn halt() -> Vec<u8> {
    let t = |s: &str| Value::Text(s.into());
    let (s, at) = (bundle_v2(), chrono::Utc::now().timestamp_millis() as u64);
    let mut m = vec![
        (t("accord_root"), t(FAMILY_KEY_ID)),
        (t("asserted_at"), Value::Uint(at)),
        (t("author"), t(s.holder_identity_ref(0))),
        (t("invocation_id"), t("halt-history")),
        (t("nonce"), Value::Bytes(vec![7; 32])),
        (t("valid_until"), Value::Uint(at + 3_600_000)),
    ];
    m.sort_by_key(|(k, _)| cde::encode(k));
    let (key, iss) = (s.holder_key(0), s.holder_identity_ref(0));
    let family = FAMILY_CONSTITUTIONAL;
    let m = Value::Map(m);
    ciris_verify_core::edition2::sign_row_statement(
        &key,
        iss,
        FAMILY_KEY_ID,
        "scores",
        family,
        &m,
        vec![],
    )
    .unwrap()
}

/// What is taken away below every door.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Gone {
    Latch,
    Judged,
    Statement,
}

#[cfg(not(feature = "ceg-under-test"))]
async fn take(_: &Engine, path: &Path, halt: &RowId, gone: Gone) {
    let sql = rusqlite::Connection::open(path).unwrap();
    let done = match gone {
        Gone::Latch => sql.execute("DELETE FROM accord_active_halt", []),
        Gone::Judged => sql.execute(
            "DELETE FROM ceg_fold_state WHERE row_id = ?1",
            [&halt.0[..]],
        ),
        // this store knows no damage: the bytes are there and are nobody's statement
        Gone::Statement => sql.execute(
            "UPDATE ceg_statements SET bytes = zeroblob(length(bytes)) WHERE row_id = ?1",
            [&halt.0[..]],
        ),
    };
    assert_eq!(done.unwrap(), 1, "{gone:?}");
}

#[cfg(feature = "ceg-under-test")]
async fn take(engine: &Engine, _: &Path, halt: &RowId, gone: Gone) {
    use sha2::Digest as _;
    let ciris_persist::BackendDispatch::Ceg(ceg) = engine.backend() else {
        panic!("not the CEG store");
    };
    let latch = sha2::Sha256::digest(FAMILY_KEY_ID);
    let tests = ceg.for_tests();
    let (space, key) = match gone {
        Gone::Latch => ("HALTS", &latch[..]),
        Gone::Judged => ("FOLD", &halt.0[..]),
        Gone::Statement => {
            assert_eq!(tests.damage_row(&halt.0).await.unwrap(), 1);
            return;
        }
    };
    assert!(tests.fact(space, key).await.unwrap().is_some(), "{gone:?}");
    tests.delete_fact(space, key).await.unwrap();
    if gone == Gone::Latch {
        // this store keeps it twice
        for copy in tests.fact_keys(space).await.unwrap() {
            tests.delete_fact(space, &copy).await.unwrap();
        }
    }
}

/// What the news of the new store says of halts that were put in force at a read: whether this node had judged each before. `None`: today's
/// store has no news.
fn told(e: &Engine, halt: &RowId) -> Option<Vec<bool>> {
    #[cfg(feature = "ceg-under-test")]
    {
        use ciris_persist::store::ceg::Signal;
        let news = e.store_news().expect("this backend has news");
        let halts = &news.halts_in_force_anew;
        let (row, now) = (halt.0, chrono::Utc::now());
        let right = |h: &&ciris_persist::store::ceg::HaltInForceAnew| {
            h.row == row && h.accord == FAMILY_KEY_ID && (now - h.since).num_seconds() < 60
        };
        assert_eq!(halts.iter().filter(right).count(), halts.len(), "{halts:?}");
        assert!(halts.is_empty() || !news.is_well());
        let mut signals = e.store_signals().expect("and signals");
        let all = std::iter::from_fn(|| signals.try_recv().ok());
        let sent = all
            .filter(|s| *s == Signal::HaltInForceAnew { row })
            .count();
        assert_eq!(sent, halts.len());
        Some(halts.iter().map(|h| h.judged_before).collect())
    }
    #[cfg(not(feature = "ceg-under-test"))]
    {
        let _ = (e, halt);
        None
    }
}

/// How the halt came to be held.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Came {
    /// By the accord's door, which judged it and wrote the latch.
    ByTheDoor,
    /// The same, and then a later bundle gave its signer another key.
    ThenItsSignerLostTheSeat,
    /// The statement is held and nobody judged it: what a cut behind the door's first write leaves.
    HeldOnly,
}

/// What a node says of the halt.
#[derive(Debug, PartialEq)]
struct Said {
    /// The history: whether the halt is listed, and whether it is in force here.
    listed: Option<bool>,
    /// The latch is written, before anybody asks anything else.
    latched: bool,
    /// Asked afterwards, and after a start.
    halted: [bool; 2],
    /// What the host is told after the read ([`told`]).
    told: Option<Vec<bool>>,
}

const WAITED: Duration = Duration::from_millis(2500);

/// The time that is left of the halt, if it stands.
async fn left(e: &Engine, halt: &RowId) -> Option<u64> {
    let d = e.federation_directory();
    let h = halt_in_force(d.as_ref(), FAMILY_KEY_ID, chrono::Utc::now()).await;
    let h = h.expect("asked").filter(|h| h.halt_row == Some(*halt))?;
    Some(h.remaining_ms.expect("a halt of one holder runs out"))
}

/// Bring the halt in, wait, take away what is lost, start, and read the history. How much of the waiting the halt has counted, too.
async fn history(came: Came, gone: &[Gone]) -> (Said, Option<bool>) {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("node");
    let (statement, engine) = (halt(), open(&path).await);
    let row = RowId::of_statement(&statement).unwrap();
    let d = engine.federation_directory();
    let mut whole = None;
    if came == Came::HeldOnly {
        let held = put_statement(d.as_ref(), &statement, None, INGEST_TIER).await;
        held.expect("held");
    } else {
        put_accord_row(d.as_ref(), &statement).await.expect("kept");
        whole = left(&engine, &row).await;
        let now = told(&engine, &row).unwrap_or_default();
        assert!(
            now.is_empty(),
            "a halt that comes in is no news of this kind"
        );
    }
    if came == Came::ThenItsSignerLostTheSeat {
        let later = recover_v2(bundle_v2(), HOLDER_SEEDS[0]);
        let later = install_ceremony_v2(d.as_ref(), &later).await;
        later.expect("the later bundle");
    }
    tokio::time::sleep(WAITED).await;
    for g in gone {
        take(&engine, &path, &row, *g).await;
    }
    drop((d, engine));

    let engine = open(&path).await;
    let d = engine.federation_directory();
    // a record that names no halt is written too
    let latched = || async {
        let latch = d.get_halt_latch(FAMILY_KEY_ID).await.unwrap();
        latch.is_some_and(|l| l.contains(&row.hex()))
    };
    let before = latched().await;
    let events = engine.accord_history(0).await;
    // where SQLite cannot read one statement, there is no history at all
    let no_history = gone.contains(&Gone::Statement) && cfg!(not(feature = "ceg-under-test"));
    assert_eq!(events.is_err(), no_history, "{events:?}");
    let events = events.unwrap_or_default();
    let listed = events.iter().find(|e| e.row == row);
    let listed = listed.map(|e| e.in_force_here);
    let latched = latched().await;
    assert_eq!(before, latched, "the start has done it");
    let news = told(&engine, &row);
    let now = left(&engine, &row).await;
    #[cfg(feature = "ceg-under-test")]
    if gone.contains(&Gone::Statement) {
        // the news names the statement, and that it stopped something
        let ciris_persist::BackendDispatch::Ceg(ceg) = engine.backend() else {
            panic!("not the CEG store");
        };
        let damaged = ceg.damaged_statements().await.unwrap();
        assert_eq!((damaged.len(), damaged[0].row), (1, row.0));
        assert_eq!(damaged[0].stopped, Some("a halt"));
        assert!(!engine.store_news().unwrap().is_well());
    }
    drop((d, engine));
    let engine = open(&path).await;
    let later = left(&engine, &row).await;
    let again = told(&engine, &row).unwrap_or_default();
    assert!(again.is_empty(), "it is told once");
    if let (Some(now), Some(later)) = (now, later) {
        assert!(later <= now, "a start does not wind it up");
    }
    // whether the time before the read is counted
    let waited = whole.zip(now).map(|(whole, now)| {
        let counted = whole - now.min(whole);
        println!("{came:?} {gone:?}: {counted} ms counted, {now} left");
        counted >= WAITED.as_millis() as u64
    });
    let halted = [now.is_some(), later.is_some()];
    let said = Said {
        listed,
        latched,
        halted,
        told: news,
    };
    (said, waited)
}

#[tokio::test(flavor = "multi_thread")]
async fn the_history_puts_a_held_halt_in_force() {
    use Came::*;
    use Gone::*;
    let stands = |told: &[bool]| Said {
        listed: Some(true),
        latched: true,
        halted: [true, true],
        told: cfg!(feature = "ceg-under-test").then(|| told.to_vec()),
    };
    // nothing is lost: the time has run on
    assert_eq!(history(ByTheDoor, &[]).await, (stands(&[]), Some(true)));
    // the read writes the latch, and the time counts from the read
    for (gone, judged) in [(&[Latch][..], true), (&[Latch, Judged], false)] {
        let said = history(ByTheDoor, gone).await;
        assert_eq!(said, (stands(&[judged]), Some(false)), "{gone:?}");
    }
    // the door for every statement writes it down as well, and since 63.11.0 the record that it was judged too
    assert_eq!(history(HeldOnly, &[]).await, (stands(&[]), None));
    assert_eq!(history(HeldOnly, &[Latch]).await, (stands(&[true]), None));
    // what a cut behind its first write leaves the start does
    let said = history(HeldOnly, &[Latch, Judged]).await;
    assert_eq!(said, (stands(&[false]), None));
    // the signer has no seat any more: the record that it was judged is enough
    let said = history(ThenItsSignerLostTheSeat, &[Latch]).await;
    assert_eq!(said, (stands(&[true]), Some(false)));
}

/// The two in which a halted node goes on. The history does not bring the halt back.
#[tokio::test(flavor = "multi_thread")]
async fn the_history_does_not_bring_these_back() {
    let goes_on = |listed| Said {
        listed,
        latched: false,
        halted: [false, false],
        told: cfg!(feature = "ceg-under-test").then(Vec::new),
    };
    let gone = [Gone::Latch, Gone::Judged];
    let (said, _) = history(Came::ThenItsSignerLostTheSeat, &gone).await;
    assert_eq!(said, goes_on(Some(false)), "it is listed, and not in force");
    let (said, _) = history(Came::ByTheDoor, &[Gone::Latch, Gone::Statement]).await;
    assert_eq!(said, goes_on(None), "nobody can read it");
}
