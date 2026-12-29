//! v63.6.0 -- **what the first start after a change of the proof rules costs**.
//! A kept voice proof belongs to the rules it was run under
//! (`ask::voice_gate::PROOF_RULES`), so a release that moves CIRISVerify runs
//! every proof again, each when its statement is first read, and then keeps it.
//! Here: a store on disk with many statements; every one read once under the
//! new rules, and once more after another start.
//!
//! `FIRST_START_ROWS` sets the size (default 300), `FIRST_START_DIR` keeps the
//! store for another program to open.

#![cfg(feature = "sqlite")]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::counters::counters;
use ciris_persist::ask::rows::{load_row, Loaded};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::composite_public_key;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;
use std::time::Instant;

fn signer(n: u32) -> Arc<LocalSigner> {
    let mut seed = [0x5A; 32];
    seed[..4].copy_from_slice(&n.to_be_bytes());
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "first-start").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("first-start-{n}"),
        Some(Arc::new(mldsa)),
        Some("first-start".into()),
    ))
}

/// Every row read once, as a start's readers do between them: how many proofs
/// were run, and how long it took.
async fn read_all(e: &Engine, ids: &[RowId]) -> (u64, f64) {
    let dir = e.federation_directory();
    let (before, t) = (counters().proofs_run, Instant::now());
    ciris_persist::ask::rows::Scan::shared(dir.as_ref())
        .await
        .expect("the store");
    for id in ids {
        let l = load_row(dir.as_ref(), id).await.expect("read");
        assert!(matches!(l, Loaded::Row(_)), "{l:?}");
    }
    (counters().proofs_run - before, t.elapsed().as_secs_f64())
}

/// Say of every kept proof that it was run under other rules, and close the store. How many there were.
async fn other_rules(node: Engine, file: &std::path::Path) -> usize {
    #[cfg(feature = "ceg-under-test")]
    if let ciris_persist::BackendDispatch::Ceg(b) = node.backend() {
        return b.for_tests().proofs_are_of("verify-0.0.0/1").await.unwrap();
    }
    drop(node);
    let sql = rusqlite::Connection::open(file).expect("open");
    sql.execute("UPDATE local_voice_proofs SET rules = 'verify-0.0.0/1'", [])
        .expect("update")
}

#[tokio::test(flavor = "multi_thread")]
async fn proofs_run_again_once_after_the_rules_moved() {
    let rows: u32 = std::env::var("FIRST_START_ROWS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300);
    let tmp = tempfile::tempdir().expect("dir");
    let home = std::env::var_os("FIRST_START_DIR")
        .map_or_else(|| tmp.path().to_path_buf(), std::path::PathBuf::from);
    let file = home.join("store.db");
    let dsn = format!("sqlite:///{}", file.display());

    let node = Engine::with_signer_pre_genesis(signer(0), &dsn)
        .await
        .expect("engine");
    let t = Instant::now();
    let mut ids = Vec::new();
    for n in 1..=rows {
        let s = signer(n);
        let key = composite_public_key(&s).await.expect("key");
        let d: Draft = key_record_draft(&key, &["user"], 0, None, None).expect("record");
        let sig = s.sign_composite(&d.sig_structure).await.expect("sign");
        let st = d.assemble(sig);
        node.put_edition2_statement(&st, None).await.expect("kept");
        ids.push(RowId::of_statement(&st).expect("row"));
    }
    println!(
        "{rows} statements stored in {:.1} s",
        t.elapsed().as_secs_f64()
    );
    // The kept proofs are of other rules, as after a release that moved them.
    let had = other_rules(node, &file).await;
    println!("{had} kept proofs were of other rules");

    std::fs::write(
        home.join("rows"),
        ids.iter()
            .map(|i| hex::encode(i.0) + "\n")
            .collect::<String>(),
    )
    .expect("the ids");
    // Each start is a process of its own: what one learned stays in its memory.
    let start = |when: &str| -> u64 {
        let out = std::process::Command::new(std::env::current_exe().expect("exe"))
            .args(["--exact", "one_start", "--ignored", "--nocapture"])
            .env("FIRST_START_STORE", &home)
            .output()
            .expect("a process");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(out.status.success(), "{when}: {text}");
        let line = text.lines().find(|l| l.contains("proofs run"));
        let line = line.unwrap_or_else(|| panic!("{when}: {text}"));
        println!("{when}: {line}");
        let n = line.split("proofs run ").nth(1).expect("a count");
        n.trim().parse().expect("a number")
    };
    let first = start("the first start");
    assert!(first >= u64::from(rows), "every proof again: {first}");
    // They are written down 256 at a time; a process that ends in between runs
    // the last, unwritten ones again.
    let next = start("the next start");
    assert!(next < 256, "kept from the first: {next} run again");
}

/// Run by [`proofs_run_again_once_after_the_rules_moved`] in a process of its
/// own; it needs the store that one made.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a helper process of the test above"]
async fn one_start() {
    let Some(home) = std::env::var_os("FIRST_START_STORE").map(std::path::PathBuf::from) else {
        return;
    };
    let ids: Vec<RowId> = std::fs::read_to_string(home.join("rows"))
        .expect("the ids")
        .lines()
        .map(|l| RowId(hex::decode(l).expect("hex").try_into().expect("32 bytes")))
        .collect();
    let dsn = format!("sqlite:///{}", home.join("store.db").display());
    let t = Instant::now();
    let e = Engine::with_signer_pre_genesis(signer(0), &dsn)
        .await
        .expect("engine");
    let open = t.elapsed().as_secs_f64();
    let (proofs, secs) = read_all(&e, &ids).await;
    println!("open {open:.2} s, every row read {secs:.2} s, proofs run {proofs}");
}
