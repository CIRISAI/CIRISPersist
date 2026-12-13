//! One process, one SQLite store, two engines over it (the main engine and
//! the split home's node engine). The node registers its key, the person's
//! self record and an owner binding of the node (both voices) are put, then a
//! device key record and a device occurrence follow ms apart, while reader
//! tasks loop `owner_of(node)` and an audience read on the main engine's
//! directory. After the writes, the node's owner must read as the person for
//! a couple of seconds. Repeated on a fresh store each iteration with
//! per-iteration deterministic jitter between the writes.

#![cfg(feature = "sqlite")]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::accord_root::owner_of as accord_owner_of;
use ciris_persist::ask::audience::{placement_of, AudienceContext};
use ciris_persist::ask::produce::{
    further_voice, key_record, occurrence, owner_binding, BindingScope, KeyRecord, Occurrence,
    OccurrenceKind, Pen,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const ITERATIONS: u64 = 1000;

fn seed_of(iter: u64, role: u8) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..8].copy_from_slice(&iter.to_le_bytes());
    b[8] = role;
    b[9..25].copy_from_slice(&uuid::Uuid::new_v4().as_bytes()[..16]);
    b
}

fn signer_of(seed: [u8; 32]) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "flip").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("flip-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("flip".into()),
    ))
}

/// A tiny deterministic generator for the jitter.
struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    async fn pause(&mut self, max_ms: u64) {
        let us = self.next() % (max_ms * 1000 + 1);
        tokio::time::sleep(Duration::from_micros(us)).await;
    }
}

/// Straight to the log, past the test harness's capture, as a line the
/// probe's summary keeps.
fn info(what: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "test info {what} ... ok");
}

async fn one(iter: u64, spin: Option<usize>) -> Result<(), String> {
    let mut rng = Lcg(iter.wrapping_mul(0x9E3779B97F4A7C15) ^ 0xC15);
    let home = tempfile::tempdir().expect("home");
    let dsn = format!("sqlite:///{}", home.path().join("node.db").display());

    let p_signer = signer_of(seed_of(iter, 1));
    let n_signer = signer_of(seed_of(iter, 2));
    let d_signer = signer_of(seed_of(iter, 3));
    let main = Engine::with_signer_pre_genesis(p_signer.clone(), &dsn)
        .await
        .map_err(|e| format!("main engine: {e:?}"))?;
    let node = main
        .try_split_node_engine(n_signer.clone())
        .map_err(|e| format!("split node engine: {e:?}"))?;
    // The device signs in a store of its own (as the other tests' devices do).
    let d_engine = Engine::with_signer_pre_genesis(d_signer.clone(), "sqlite::memory:")
        .await
        .map_err(|e| format!("device engine: {e:?}"))?;

    let (p_kid, p_iss) = signer_identity(&p_signer)
        .await
        .map_err(|e| format!("{e:?}"))?;
    let (n_kid, n_iss) = signer_identity(&n_signer)
        .await
        .map_err(|e| format!("{e:?}"))?;
    let (d_kid, d_iss) = signer_identity(&d_signer)
        .await
        .map_err(|e| format!("{e:?}"))?;
    let p_pen = Pen {
        kid: p_kid,
        iss: p_iss.clone(),
    };
    let n_pen = Pen {
        kid: n_kid,
        iss: n_iss.clone(),
    };
    let _d_pen = Pen {
        kid: d_kid,
        iss: d_iss.clone(),
    };
    let p_key = composite_public_key(&p_signer)
        .await
        .map_err(|e| format!("{e:?}"))?;
    let d_key = composite_public_key(&d_signer)
        .await
        .map_err(|e| format!("{e:?}"))?;

    // Readers, from the first write on.
    let stop = Arc::new(AtomicBool::new(false));
    let dir = main.federation_directory();
    let binding_row: Arc<std::sync::Mutex<Option<RowId>>> = Arc::default();
    let mut readers = Vec::new();
    // The starved variant: busy OS threads for the whole iteration, and one
    // reader that holds an old generation's kept state across a sleep.
    let spinning = Arc::new(AtomicBool::new(true));
    let mut spinners = Vec::new();
    for _ in 0..spin.unwrap_or(0) {
        let flag = spinning.clone();
        spinners.push(std::thread::spawn(move || {
            let mut x = 1u64;
            while flag.load(Ordering::Relaxed) {
                x = std::hint::black_box(x.wrapping_mul(6364136223846793005).wrapping_add(1));
            }
        }));
    }
    if spin.is_some() {
        let (dir, stop, n_iss) = (dir.clone(), stop.clone(), n_iss.clone());
        let mut jit = Lcg(iter ^ 0x51_0E);
        readers.push(tokio::spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                let ms = 1 + jit.next() % 20;
                ciris_persist::ask::rows::held(dir.as_ref(), async {
                    let _ = accord_owner_of(dir.as_ref(), &n_iss).await;
                    std::thread::sleep(Duration::from_millis(ms));
                    let _ = accord_owner_of(dir.as_ref(), &n_iss).await;
                })
                .await;
                tokio::task::yield_now().await;
            }
        }));
    }
    for lane in 0..4u8 {
        let (dir, stop, n_iss, row) = (
            dir.clone(),
            stop.clone(),
            n_iss.clone(),
            binding_row.clone(),
        );
        readers.push(tokio::spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                if lane % 2 == 0 {
                    let _ = accord_owner_of(dir.as_ref(), &n_iss).await;
                } else {
                    let _ = AudienceContext::load(dir.as_ref()).await;
                    let r = *row.lock().unwrap();
                    if let Some(r) = r {
                        let _ = placement_of(dir.as_ref(), &r).await;
                    }
                }
                tokio::task::yield_now().await;
            }
        }));
    }

    let result = async {
        // 1. the node registers its key.
        let until = chrono::Utc::now() + chrono::Duration::days(365);
        let reg = node
            .register_self_federation_key("node", Some(until), None)
            .await
            .map_err(|e| format!("register node: {e:?}"))?;
        rng.pause(3).await;
        // Instants are real ones, taken after the node's registration: a key record holds from its own `asserted_at`.
        let now_ms = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0);
        // 2. the person's self record.
        let rec: Draft = key_record_draft(&p_key, &["user"], now_ms, None, None)
            .map_err(|e| format!("{e:?}"))?;
        let p_record = main.sign_draft(&rec).await.map_err(|e| format!("{e:?}"))?;
        let door_r = main
            .put_edition2_statement(&p_record, None)
            .await
            .map_err(|e| format!("put person record: {e:?}"))?;
        // 3. the owner binding, both voices.
        let bd = owner_binding(
            &p_pen,
            &n_iss,
            &["infra:serve".to_owned()],
            &BindingScope::Federation,
            now_ms + 1,
        )
        .map_err(|e| format!("{e:?}"))?;
        let by_p = main.sign_draft(&bd).await.map_err(|e| format!("{e:?}"))?;
        let by_n = node
            .sign_draft(&further_voice(&by_p, &n_pen).map_err(|e| format!("{e:?}"))?)
            .await
            .map_err(|e| format!("{e:?}"))?;
        let door_p = main
            .put_edition2_statement(&by_p, None)
            .await
            .map_err(|e| format!("put binding: {e:?}"))?;
        let door_n = node
            .put_edition2_statement(&by_n, None)
            .await
            .map_err(|e| format!("put node voice: {e:?}"))?;
        let brow = RowId::of_statement(&by_p).ok_or("row id")?;
        *binding_row.lock().unwrap() = Some(brow);
        // 4. read at once.
        match accord_owner_of(dir.as_ref(), &n_iss).await.map(|r| r.owner) {
            Ok(Some(o)) if o == p_iss => {}
            other => {
                let why = ciris_persist::ask::voice_gate::why(dir.as_ref(), &brow).await;
                let mut node_rec = String::new();
                for st in dir
                    .edition2_statements_about("key:record", &n_iss)
                    .await
                    .unwrap_or_default()
                {
                    if let Some(r) = RowId::of_statement(&st) {
                        node_rec += &format!(
                            " [node record {r:?}: {:?}]",
                            ciris_persist::ask::voice_gate::why(dir.as_ref(), &r).await
                        );
                    }
                }
                return Err(format!(
                    "owner_of right after the binding: {other:?}; why[binding]={why:?}; doors: binding={door_p:?} node-voice={door_n:?} person-record={door_r:?} node-registered={reg:?}{node_rec}"
                ));
            }
        }
        rng.pause(15).await;
        // 5. the device key record (issuer = the person, signed by the device).
        let rec = key_record(&KeyRecord {
            key: &d_key,
            identity_types: &["user"],
            asserted_at_ms: now_ms + 2,
            valid_until_ms: None,
            evidence: None,
            room: None,
            issuer: Some(&p_iss),
        })
        .map_err(|e| format!("{e:?}"))?;
        let d_record = d_engine.sign_draft(&rec).await.map_err(|e| format!("{e:?}"))?;
        let d_out = main.put_edition2_statement(&d_record, None).await;
        let d_rec_row = RowId::of_statement(&d_record).ok_or("row id")?;
        if spin.is_some() {
            // More generations while slow readers hold older ones.
            let head0 = RowId::of_statement(&p_record).ok_or("row id")?;
            let xw = vec![7u8; 1216];
            for k in 0..20u64 {
                let extra = occurrence(
                    &p_pen,
                    &Occurrence {
                        kind: OccurrenceKind::DeviceUnderPerson { bound_key_types: &["user"] },
                        identity_key_id: &p_iss,
                        occurrence_key_id: &d_iss,
                        device_class: "watch",
                        asserted_at_ms: now_ms + 100 + k,
                        valid_until_ms: None,
                        hardware_attestation: None,
                        encryption_pubkeys: None,
                        transport: None,
                        dial_hints: &[],
                        head: &head0.0,
                        further_heads: &[],
                        cites: &[d_rec_row.0],
                        room_binding_xwing_pubkey: Some(&xw),
                        for_key_id: None,
                        at: BindingScope::SelfScope,
                    },
                )
                .map_err(|e| format!("spread draft: {e:?}"))?;
                let st = main.sign_draft(&extra).await.map_err(|e| format!("{e:?}"))?;
                let _ = main.put_edition2_statement(&st, None).await;
                rng.pause(2).await;
            }
        }
        rng.pause(20).await;
        // 6. the person's device occurrence, citing the device record.
        let head = RowId::of_statement(&p_record).ok_or("row id")?;
        let xwing = vec![7u8; 1216];
        let occ = occurrence(
            &p_pen,
            &Occurrence {
                kind: OccurrenceKind::DeviceUnderPerson { bound_key_types: &["user"] },
                identity_key_id: &p_iss,
                occurrence_key_id: &d_iss,
                device_class: "phone",
                asserted_at_ms: now_ms + 3,
                valid_until_ms: None,
                hardware_attestation: None,
                encryption_pubkeys: None,
                transport: None,
                dial_hints: &[],
                head: &head.0,
                further_heads: &[],
                cites: &[d_rec_row.0],
                room_binding_xwing_pubkey: Some(&xwing),
                for_key_id: None,
                at: BindingScope::SelfScope,
            },
        )
        .map_err(|e| format!("occurrence draft: {e:?}"))?;
        let occ_st = main.sign_draft(&occ).await.map_err(|e| format!("{e:?}"))?;
        let occ_out = main.put_edition2_statement(&occ_st, None).await;
        let occ_row = RowId::of_statement(&occ_st).ok_or("row id")?;
        // 6b. what the agent writes in the real run: a restart-style
        // re-registration through the node engine, then a burst of unrelated
        // statements through the main engine.
        let until2 = chrono::Utc::now() + chrono::Duration::days(365);
        let rereg = node
            .register_self_federation_key("node", Some(until2), None)
            .await
            .map_err(|e| format!("re-register node: {e:?}"))?;
        rng.pause(5).await;
        let mut burst = 0u32;
        for k in 0..8u64 {
            let extra = occurrence(
                &p_pen,
                &Occurrence {
                    kind: OccurrenceKind::DeviceUnderPerson { bound_key_types: &["user"] },
                    identity_key_id: &p_iss,
                    occurrence_key_id: &d_iss,
                    device_class: "tablet",
                    asserted_at_ms: now_ms + 10 + k,
                    valid_until_ms: None,
                    hardware_attestation: None,
                    encryption_pubkeys: None,
                    transport: None,
                    dial_hints: &[],
                    head: &head.0,
                    further_heads: &[],
                    cites: &[d_rec_row.0],
                    room_binding_xwing_pubkey: Some(&xwing),
                    for_key_id: None,
                    at: BindingScope::SelfScope,
                },
            )
            .map_err(|e| format!("burst draft: {e:?}"))?;
            let st = main.sign_draft(&extra).await.map_err(|e| format!("{e:?}"))?;
            if main.put_edition2_statement(&st, None).await.is_ok() {
                burst += 1;
            }
            rng.pause(2).await;
        }
        if iter < 3 {
            info(&format!(
                "iter{iter} device-record-door={d_out:?} occurrence-door={occ_out:?} reregister={rereg:?} burst-kept={burst}/8 device-record-voices={:?} occurrence-voices={:?}",
                ciris_persist::ask::voice_gate::why(dir.as_ref(), &d_rec_row).await,
                ciris_persist::ask::voice_gate::why(dir.as_ref(), &occ_row).await,
            ));
        }
        // 7. owner_of must hold as the person for ~600 ms.
        let t = Instant::now();
        let mut reads = 0u32;
        while t.elapsed() < Duration::from_millis(600) {
            let now = main.owner_of(&n_iss).await.map_err(|e| format!("{e:?}"));
            let via = accord_owner_of(dir.as_ref(), &n_iss).await.map(|r| r.owner);
            reads += 1;
            // `Engine::owner_of` answers Unsupported on this backend: it is
            // printed, never the verdict.
            let ok = matches!(&via, Ok(Some(o)) if *o == p_iss);
            if !ok {
                let mut why = String::new();
                for (label, row) in [
                    ("binding", brow),
                    ("device-record", d_rec_row),
                    ("occurrence", occ_row),
                ] {
                    why += &format!(
                        "\n  voice_readings[{label}]: {:?}\n  voice_gate::why[{label}]: {:?}",
                        main.voice_readings(&row.0).await,
                        ciris_persist::ask::voice_gate::why(dir.as_ref(), &row).await
                    );
                }
                let reading = ciris_persist::ask::seats::owner_reading(
                    dir.as_ref(),
                    &n_iss,
                    &[brow],
                )
                .await;
                let loaded = match ciris_persist::ask::rows::load_row(dir.as_ref(), &brow).await {
                    Ok(ciris_persist::ask::rows::Loaded::Unproven { .. }) => "Unproven".to_string(),
                    Ok(_) => "a row (not Unproven)".to_string(),
                    Err(e) => format!("load_row error {e:?}"),
                };
                why += &format!("\n  owner_reading={reading:?}\n  load_row(binding)={loaded}");
                return Err(format!(
                    "owner flipped after {reads} reads, {:?} into the window: engine.owner_of={now:?} accord_root={via:?}{why}",
                    t.elapsed()
                ));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok(())
    }
    .await;

    stop.store(true, Ordering::Relaxed);
    spinning.store(false, Ordering::Relaxed);
    for r in readers {
        let _ = r.await;
    }
    for t in spinners {
        let _ = t.join();
    }
    result
}

async fn run(n: u64, spin: Option<usize>) {
    let mut failures = Vec::new();
    // The probe kills a test file at 1500 s: stop a little before it and say
    // how many iterations ran.
    let began = Instant::now();
    let mut done = 0u64;
    for iter in 0..n {
        if began.elapsed() > Duration::from_secs(1300) {
            break;
        }
        done += 1;
        if let Err(e) = one(iter, spin).await {
            failures.push(format!("iteration {iter} (spin {spin:?}): {e}"));
            break;
        }
    }
    {
        use std::io::Write;
        let _ = writeln!(
            std::io::stderr(),
            "test info iterations-run {done} of {n} in {:?} spin {spin:?} ... ok",
            began.elapsed()
        );
    }
    // One line: the probe's log filter keeps lines holding "panicked".
    let report = failures.join(" ## ").replace('\n', " ## ");
    if !failures.is_empty() {
        println!("panicked| {report}");
    }
    assert!(
        failures.is_empty(),
        "assert| stopped at the first failure ({n} asked): {report}"
    );
}

fn count(var: &str, default: u64) -> u64 {
    std::env::var(var)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
}

fn cores() -> usize {
    std::thread::available_parallelism().map_or(2, usize::from)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_owner_of_a_node_does_not_flip_with_the_split_home_writes() {
    run(count("FLIP_ITERATIONS", ITERATIONS), None).await;
}

/// Two workers, busy threads at twice the cores, a reader that sleeps inside
/// a held read door, and twenty more writes across the device window.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn starved_2x_the_owner_of_a_node_does_not_flip() {
    run(count("FLIP_STARVED_ITERATIONS", 500), Some(2 * cores())).await;
}

/// The same with eight times the cores.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn starved_8x_the_owner_of_a_node_does_not_flip() {
    run(count("FLIP_STARVED_ITERATIONS", 500), Some(8 * cores())).await;
}
