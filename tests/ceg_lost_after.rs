//! When a store finds that it lost facts, it notes how many statements there were then (CIRISPersist#1389,
//! `design/ceg-store/step2/ERASE.md`, section 8). The note is written once for a loss, and again when more was lost. The power
//! goes behind every operation of the open that writes it.
#![cfg(feature = "ceg-under-test")]

#[path = "common/erase_scene.rs"]
mod erase_scene;

#[path = "common/door_cuts.rs"]
mod door_cuts;

use ceg_store::sim::SimFiles;
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::FederationDirectory as _;
use ciris_persist::store::ceg::CegBackend;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::sign_row_statement;
use door_cuts::*;
use std::sync::Arc;

const ME: &str = "urn:ietf:params:oauth:ckt:sha-256:me";

async fn put(ceg: &CegBackend, n: u64) -> RowId {
    put_naming(ceg, n, None).await
}

/// A row, or the withdrawal of one.
async fn put_naming(ceg: &CegBackend, n: u64, withdraws: Option<RowId>) -> RowId {
    put_in(ceg, n, withdraws, "chat:general").await
}

async fn put_in(ceg: &CegBackend, n: u64, withdraws: Option<RowId>, family: &str) -> RowId {
    let key = ciris_crypto::composite::CompositeSigningKey::from_seeds(&[2; 32], &[3; 32]);
    let text = |s: &str| Value::Text(s.to_owned());
    let mut payload = vec![
        (text("asserted_at"), Value::Uint(1_000 + n)),
        (text("author"), text(ME)),
    ];
    if let Some(row) = withdraws {
        let target = ciris_verify_core::edition2::row_ref(&row.0);
        payload.push((text("refs"), Value::Map(vec![(text("target"), target)])));
    }
    let typ = withdraws.map_or("scores", |_| "withdraws");
    let payload = Value::Map(payload);
    let family = match family.contains('{') {
        true => ciris_verify_core::namespace_match::family_id(family),
        false => family.to_owned(),
    };
    let bytes = sign_row_statement(&key, ME, ME, typ, &family, &payload, vec![]);
    let bytes = bytes.expect("signed");
    let row = decode_statement(&bytes).expect("decode");
    ceg.put_edition2_statement(&row).await.expect("put");
    row.row_id
}

/// What the store noted: the number of the newest statement at that time.
async fn note(ceg: &CegBackend) -> Option<u64> {
    let said = ceg.for_tests().fact("PURGE_NOTICES", b"lost").await;
    let said = said.expect("read")?;
    assert_eq!(said.len(), 16, "the statement and the number of losses");
    Some(u64::from_be_bytes(
        said[..8].try_into().expect("eight bytes"),
    ))
}

async fn open(files: &SimFiles) -> CegBackend {
    let name = Named::new(files);
    CegBackend::open(name.0.clone()).await.expect("open")
}

#[tokio::test]
async fn the_note_is_written_once_whenever_the_power_goes() {
    let files = SimFiles::new().deletes_are_safe();
    let ceg = open(&files).await;
    for n in 0..3 {
        put(&ceg, n).await;
    }
    assert_eq!(note(&ceg).await, None, "nothing is lost");
    drop(ceg);
    let mut disk = files.disk();
    disk.0.insert("facts-lost".into(), Arc::new(vec![]));

    let files = SimFiles::from_disk(disk, true).deletes_are_safe();
    // it goes to the disk at the end at the latest
    drop(open(&files).await);
    let operations = files.record().len();
    let ceg = open(&files).await;
    let newest = note(&ceg).await.expect("noted");
    let numbers = ceg.everything().expect("a look");
    let numbers = numbers.iter().filter(|l| l.starts_with("statement "));
    let numbers = numbers.map(|l| l.split(' ').nth(2).unwrap().parse::<u64>().unwrap());
    assert_eq!(numbers.max(), Some(newest));
    drop(ceg);
    // on so many of them the power went before the note was there, and after
    let (mut cuts, mut before, mut after) = (0, 0, 0);
    for state in states(&files, 0..=operations).await {
        cuts += state.disks;
        let files = SimFiles::from_disk(state.disk, false);
        let ceg = open(&files).await;
        match note(&ceg).await {
            None => before += state.disks,
            Some(_) => after += state.disks,
        }
        drop(ceg);
        let ceg = open(&files).await;
        assert_eq!(note(&ceg).await, Some(newest), "first at {}", state.first);
        put(&ceg, 9).await;
        drop(ceg);
        let ceg = open(&files).await;
        assert_eq!(note(&ceg).await, Some(newest), "a later open leaves it");
    }
    // 336 of 55 operations when this was written
    // 98 and 238
    assert!(before > 50 && after > 100, "{before} before, {after} after");
    assert!(cuts > 250, "{cuts} disks");
}

/// A second loss moves the note, and an open that finds no more loss leaves it.
#[tokio::test]
async fn a_second_loss_moves_the_note() {
    use ciris_persist::store::ceg::for_tests::lose_fact;
    let home = tempfile::tempdir().expect("tempdir");
    let folder = home.path().join("store");
    let mut notes = Vec::new();
    for round in 0..3u8 {
        let key = [round + 1; 32];
        let ceg = CegBackend::open(&folder).await.expect("open");
        put(&ceg, u64::from(round)).await;
        let fact = ceg.for_tests().put_fact("ROW_STUBS", &key, b"x").await;
        fact.expect("a fact to lose");
        drop(ceg);
        assert_eq!(lose_fact(&folder, &key).expect("lost"), 1);
        for _ in 0..2 {
            // the first writes it at its end
            drop(CegBackend::open(&folder).await.expect("open"));
            let ceg = CegBackend::open(&folder).await.expect("open");
            assert!(!ceg.for_tests().absence_is_sure());
            notes.push(note(&ceg).await.expect("noted"));
            put(&ceg, 100 * u64::from(round) + notes.len() as u64).await;
        }
    }
    println!("{notes:?}");
    let [a, again_a, b, again_b, c, again_c] = notes[..] else {
        panic!("{notes:?}")
    };
    assert_eq!((a, b, c), (again_a, again_b, again_c), "{notes:?}");
    assert!(a < b && b < c, "{notes:?}");
}

/// The rows that wait for a word. No keys are told here, so every row is taken for this device's.
async fn waiting(ceg: &CegBackend) -> Vec<RowId> {
    let all = ceg.words_to_ask().await.expect("the list");
    let mut rows: Vec<_> = all.iter().map(|w| RowId(w.row)).collect();
    rows.sort_unstable();
    rows
}

/// Of a withdrawal that came after the loss no word can be lost, unless more was lost since. A node that finds the loss with a full
/// disk starts, and what may be lost waits there as anywhere.
#[tokio::test]
async fn a_loss_is_noted_with_the_next_change_and_a_full_disk_stops_no_start() {
    let files = SimFiles::new().deletes_are_safe();
    let ceg = open(&files).await;
    let old = put(&ceg, 1).await;
    put_naming(&ceg, 2, Some(old)).await;
    assert!(waiting(&ceg).await.is_empty(), "nothing is lost");
    drop(ceg);
    let mut disk = files.disk();
    // as a loss is written down on a full disk: that there is one, and not where
    disk.0.insert("facts-lost".into(), Arc::new(vec![]));

    for (full, more) in [(false, false), (true, false), (false, true)] {
        let files = SimFiles::from_disk(disk.clone(), false).deletes_are_safe();
        if full {
            files.set_free(Some(0));
        }
        let ceg = open(&files).await;
        // that the disk is full is asked of the disk, for the start is to go on as if it was not
        let other = ceg_store::files::Files::open(&files, "of-the-test", true);
        let written = other.map(|f| ceg_store::files::File::write_at(&f.expect("made"), b"x", 0));
        assert_eq!(written.is_ok_and(|w| w.is_ok()), !full, "{full} {more}");
        assert_eq!(waiting(&ceg).await, [old], "{full} {more}");
        files.set_free(None);
        let new = put(&ceg, 3).await;
        put_naming(&ceg, 4, Some(new)).await;
        if more {
            ceg.for_tests().count_one_more_loss();
        }
        let mut expected = vec![old];
        expected.extend(more.then_some(new));
        expected.sort_unstable();
        assert_eq!(waiting(&ceg).await, expected, "{full} {more}");
        assert_eq!(note(&ceg).await, None, "no change of facts came yet");
        // The power goes before anything of the loss is written: it is found again, and more rows wait, never fewer.
        let killed = open(&SimFiles::from_disk(files.disk(), false)).await;
        let mut all = vec![old, new];
        all.sort_unstable();
        assert_eq!(waiting(&killed).await, all, "{full} {more}, killed");
        drop((killed, ceg));
        let ceg = open(&files).await;
        assert!(note(&ceg).await.is_some());
    }
}

/// That more losses are counted than the note says is enough to move it, also where the open finds no damage itself.
#[tokio::test]
async fn a_higher_count_alone_moves_the_note() {
    // as `ceg-store/src/store/lost.rs` writes it: where each loss is, 8 bytes each
    let lost = |places: u64| {
        let places = (1..=places).flat_map(|n| (4 << 60 | n).to_le_bytes());
        let all = b"records are lost; where:".iter().copied().chain(places);
        Arc::new(all.collect::<Vec<u8>>())
    };
    // of a store that was used: a note of a loss and no log is a log that was lost
    let first = SimFiles::new().deletes_are_safe();
    drop(open(&first).await);
    let mut disk = first.disk();
    let mut notes = Vec::new();
    for (n, losses) in [1, 1, 2, 2, 3].into_iter().enumerate() {
        disk.0.insert("facts-lost".into(), lost(losses));
        let files = SimFiles::from_disk(disk, false).deletes_are_safe();
        let ceg = open(&files).await;
        put(&ceg, n as u64).await;
        drop(ceg);
        let ceg = open(&files).await;
        notes.push(note(&ceg).await.expect("noted"));
        drop(ceg);
        disk = files.disk();
    }
    // each time as many statements as there were at the first open that counted so many
    assert_eq!(notes, [0, 0, 2, 2, 4]);
}

/// An engine whose store lost records starts with a disk that is full from before the start on. It answers reads and tells of the
/// loss, though nothing of it can be written. What wants to write hears that the disk is full.
#[tokio::test]
async fn an_engine_starts_with_a_loss_and_a_full_disk() {
    let first = SimFiles::new().deletes_are_safe();
    let place = Named::new(&first);
    let one = erase_scene::person(0xD3, &place.address()).await;
    let put = one.engine.put_edition2_statement(&one.record, None).await;
    put.expect("held");
    let row = RowId::of_statement(&one.record).expect("a row");
    drop((one, place));
    let other = erase_scene::person(0xD4, "sqlite::memory:").await.record;
    let mut disk = first.disk();
    disk.0.insert("facts-lost".into(), Arc::new(vec![]));

    for tries_to_write in [false, true] {
        let files = SimFiles::from_disk(disk.clone(), false).deletes_are_safe();
        files.set_free(Some(0));
        let place = Named::new(&files);
        let one = erase_scene::person(0xD3, &place.address()).await;
        let e = &one.engine;
        let reads = async || {
            let dir = e.federation_directory();
            assert_eq!(dir.edition2_voices(&row).await.expect("read").len(), 1);
            let lost = e
                .everything_lost()
                .await
                .expect("read")
                .expect("the CEG store");
            assert!(lost.records_lost && e.store_news().expect("news").records_lost);
        };
        reads().await;
        let write = async || {
            let put = e.put_edition2_statement(&other, None).await;
            put.map(|_| ()).map_err(|e| e.to_string())
        };
        if tries_to_write {
            let said = write().await.expect_err("no room");
            assert!(said.contains("the disk is full"), "{said}");
            let said = write().await.expect_err("no room");
            assert!(
                said.contains("the store was stopped by an earlier error"),
                "{said}"
            );
            reads().await;
        } else {
            // longer than the store waits before it writes by itself what was left (`quiet.rs`): the note alone starts no such write
            tokio::time::sleep(std::time::Duration::from_secs(4)).await;
            reads().await;
        }
        files.set_free(None);
        // the first write that fails stops the writing until the next start, also when there is room again
        assert_eq!(write().await.is_err(), tries_to_write);
        drop((one, place));
        let place = Named::new(&files);
        let one = erase_scene::person(0xD3, &place.address()).await;
        let put = one.engine.put_edition2_statement(&other, None).await;
        put.expect("a new start writes again");
    }
}

/// The whole log of facts is lost, and the host has not judged that yet: each open tells of it. It was lost once, so the note stays
/// where the first open put it, and what was withdrawn since does not wait.
#[tokio::test]
async fn a_lost_log_that_is_told_at_every_open_moves_the_note_once() {
    let files = SimFiles::new().deletes_are_safe();
    let ceg = open(&files).await;
    let old = put(&ceg, 1).await;
    put_naming(&ceg, 2, Some(old)).await;
    // so that there is a log of facts
    let fact = ceg.for_tests().put_fact("ROW_STUBS", &[1; 32], b"x").await;
    fact.expect("put");
    drop(ceg);
    let mut disk = files.disk();
    let of_facts = |name: &String| name.starts_with("own-") || name == "index";
    disk.0.retain(|name, _| !of_facts(name));

    let files = SimFiles::from_disk(disk, false).deletes_are_safe();
    let mut notes = Vec::new();
    for start in 0..4 {
        let ceg = open(&files).await;
        assert_eq!(ceg.news().logs_lost.len(), 1, "start {start}: it is told");
        assert_eq!(waiting(&ceg).await, [old], "start {start}");
        let new = put(&ceg, 10 + 2 * start).await;
        put_naming(&ceg, 11 + 2 * start, Some(new)).await;
        drop(ceg);
        let ceg = open(&files).await;
        notes.push(note(&ceg).await.expect("noted"));
    }
    notes.dedup();
    assert_eq!(notes.len(), 1, "{notes:?}");
}

/// A measurement: the first takedown sweep of an open, which looks at the header of each members' removal once, and the ones after
/// it, which do not. `reports`: the headers are of removals, else of anything else, as the cuts of withdrawals.
/// Optimised: `CARGO_PROFILE_DEV_OPT_LEVEL=2`, with `--ignored --nocapture`.
#[tokio::test]
#[ignore = "a measurement"]
async fn how_long_the_first_sweep_looks() {
    use ciris_persist::federation::steward_purge::{PurgeExecution, PurgePlane, PurgeTombstone};
    use std::time::Instant;
    let many = [0u64, 1_000, 10_000];
    for (headers, reports) in many.into_iter().flat_map(|n| [(n, false), (n, true)]) {
        let home = tempfile::tempdir().expect("tempdir");
        let address = format!("ceg://{}", home.path().join("store").display());
        let ceg = CegBackend::open(home.path().join("store"));
        let ceg = ceg.await.expect("open");
        for n in 0..headers {
            use sha2::Digest as _;
            let id = match reports {
                true => put_in(&ceg, n, None, "content_class:{class}").await.hex(),
                false => hex::encode(sha2::Sha256::digest(n.to_le_bytes())),
            };
            // as large as the header of a takedown, whose notice is in it as hex
            let header = PurgeExecution {
                notice_id: id.clone(),
                selection_digest: id.clone(),
                claimant_key_id: ME.to_owned(),
                legal_basis: "community_standards".to_owned(),
                record_count: 1,
                notice_jcs: "ab".repeat(4_500),
                cosignatures_json: "[]".to_owned(),
                executed_by: ME.to_owned(),
                origin: "local".to_owned(),
                executed_at: chrono::Utc::now(),
                admitted_at: chrono::Utc::now(),
                finalized_at: Some(chrono::Utc::now()),
            };
            let tombstone = PurgeTombstone {
                notice_id: id.clone(),
                ordinal: 0,
                plane: PurgePlane::Blob,
                record_ref: id,
                derived_from: None,
            };
            let put = ceg.put_erasure_execution(&header, &[tombstone]).await;
            put.expect("put");
        }
        drop(ceg);
        let (mut first, mut later) = (Vec::new(), Vec::new());
        for _ in 0..7 {
            let one = erase_scene::person(0xD3, &address).await;
            for all in [&mut first, &mut later] {
                let from = Instant::now();
                one.engine.takedown_sweep().await.expect("sweep");
                all.push(from.elapsed().as_secs_f64() * 1e3);
            }
        }
        for all in [&mut first, &mut later] {
            all.sort_by(f64::total_cmp);
        }
        println!(
            "{headers} headers, of removals {reports}: the first sweep {:.2} ms ({:.2} to {:.2}), one after it {:.2} ms",
            first[3], first[0], first[6], later[3]
        );
    }
}
