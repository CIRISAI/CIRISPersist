//! No command of the tool changes a store: not a byte, not a name, not the time of a file, however the store is hurt. An
//! owner runs it before a repair, and what it changed nobody could look at again.
#![cfg(all(feature = "redb", feature = "check", any(unix, windows)))]
mod store_common;
mod tool_common;
use ceg_store::{
    log::Change,
    sim::{Disk, Rng, SimFiles},
};
use std::{
    collections::BTreeSet,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    thread,
};
use store_common::{env, id, key, open_as, seeded, settings, Run};
use tool_common::*;

/// What `tests/proof_hurt.rs` does to a file.
#[derive(Clone, Copy, Debug)]
enum Hurt {
    Bit,
    /// 512 bytes that became zeros, or anything.
    Zeros,
    Noise,
    /// Both copies of a header.
    Header,
    AllZeros,
    Gone,
    /// The end is missing.
    Cut,
}
use Hurt::*;
const HURTS: [Hurt; 7] = [Bit, Zeros, Noise, Header, AllZeros, Gone, Cut];

fn hurt(disk: &mut Disk, name: &str, hurt: Hurt, rng: &mut Rng) {
    let Some(file) = disk.0.get_mut(name) else { return };
    let b = Arc::make_mut(file);
    let at = rng.below(b.len().max(1) as u64) as usize;
    let sector = at / 512 * 512..b.len().min(at / 512 * 512 + 512);
    match hurt {
        Bit => b.iter_mut().skip(at).take(1).for_each(|b| *b ^= 1 << rng.below(8)),
        Zeros => b[sector].fill(0),
        Noise => b[sector].iter_mut().for_each(|b| *b = rng.next() as u8),
        Header => b.iter_mut().take(1024).for_each(|b| *b = 0),
        AllZeros => b.fill(0),
        Cut => b.truncate(at),
        Gone => _ = disk.0.remove(name),
    }
}

/// Stores as `tests/proof_hurt.rs` has them: many segments, one file for each log, and that with a piece begun. Then one
/// whose power went in the middle of its work, and one that was damaged before.
fn stores() -> Vec<Disk> {
    let make = |small: bool, unfinished: bool| {
        let (files, mut set) = (SimFiles::new(), settings());
        if small {
            (set.log.statements, set.log.facts) = (64 << 20, 4 << 20);
        }
        let mut run = Run::new(&files, 3, set, None).unwrap();
        (0..34).for_each(|_| run.step().unwrap());
        for n in 0..6u8 {
            run.store().change(&[Change { space: 1, key: &[b'z', n % 3], value: Some(&[n; 300]) }]).unwrap();
        }
        if unfinished {
            let mut w = run.store().begin_piece(&id(77 << 40), 3000).unwrap();
            w.write(&[7; 1000]).unwrap();
        }
        run.store().flush().unwrap();
        drop(run);
        files
    };
    let many = make(false, false);
    let record = many.record();
    let cut = record.disk(record.len() * 2 / 3, 5, &mut seeded(8));
    // one that was damaged and opened before: it has the record of kind 8 in both logs
    let mut mended = many.disk();
    mended.0.remove("index");
    damage_first_records(mended.0.iter_mut().map(|(n, b)| (n, Arc::make_mut(b))), 2);
    let files = SimFiles::from_disk(mended, false);
    open_as(&files, 1, settings()).unwrap().0.close().unwrap();
    let mended = files.disk();
    for log in ["log-", "own-"] {
        assert!(written_over(mended.0.iter().map(|(n, b)| (n, &**b)), log) > 0, "{log}");
    }
    // one whose logs were lost, and it went on without them: their files are set aside
    let mut lost = many.disk();
    lost.0.iter_mut().filter(|(n, _)| n.contains("-0")).for_each(|(_, b)| Arc::make_mut(b).fill(0));
    let files = SimFiles::from_disk(lost, false);
    let mut word = settings();
    word.log.begin_lost_anew = true;
    open_as(&files, 1, word).unwrap().0.close().unwrap();
    let lost = files.disk();
    assert!(["log-first", "own-first"].iter().all(|n| lost.0[*n].starts_with(b"cegaside")));
    vec![many.disk(), make(true, false).disk(), make(true, true).disk(), cut, mended, lost]
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// Every form of every command there is.
fn commands() -> Vec<Vec<String>> {
    let (row, key, piece) = (hex(&id(1)), hex(&key(1)), hex(&id(77 << 40)));
    let all = [
        "list".to_owned(),
        "list --by-id".into(),
        "list --from 2 --to 9 --limit 3".into(),
        "list --facts 1".into(),
        "list --pieces".into(),
        "show 1".into(),
        format!("show {row}"),
        format!("show --key {key}"),
        "show --fact 1 text:z".into(),
        "show --fact 1 7a00 --print-the-secret-value".into(),
        format!("show --piece {piece}"),
        "show --aside log-00000001".into(),
        "check".into(),
        "export".into(),
        "export --from 2 --to 9".into(),
        "check --what".into(),
    ];
    all.iter().map(|c| c.split(' ').map(Into::into).collect()).collect()
}

/// A command that is new has to be tried here too.
#[test]
fn every_command_is_tried() {
    let help = String::from_utf8(tool().arg("help").output().unwrap().stdout).unwrap();
    let words = |l: &str| l.strip_prefix("  ceg-store ").and_then(|l| l.split_whitespace().next()).map(str::to_owned);
    let there: BTreeSet<_> = help.lines().filter_map(words).collect();
    let tried: BTreeSet<_> = commands().iter().map(|c| c[0].clone()).collect();
    assert_eq!(there, tried);
    assert!(there.len() == 4 && help.contains("No command changes STORE"), "{help}");
    assert!(help.contains("Bring old files of a log back only into a copy of STORE"), "{help}");
    // what an owner does with a file that `list --pieces` marks
    assert!(help.contains("still names\nit: keep the file, and keep the index"), "{help}");
}

/// `TOOL_READS`: how often each file is hurt in each way, at another place.
#[test]
fn no_command_changes_a_hurt_store() {
    let mut cases = vec![];
    for (s, disk) in stores().iter().enumerate() {
        for name in disk.0.keys().filter(|n| *n != "index" && *n != "lock") {
            for hurt in HURTS {
                (0..env("TOOL_READS", 1)).for_each(|n| cases.push((s, name.clone(), hurt, n)));
            }
        }
    }
    let (stores, commands) = (stores(), commands());
    let next = AtomicUsize::new(0);
    let [runs, by_open, by_check, damaged, hurts, opened] = [(); 6].map(|()| AtomicUsize::new(0));
    let one = |i: usize| {
        let (s, name, how, _) = &cases[i];
        let mut rng = seeded(i as u64 * 7 + 1);
        let mut disk = stores[*s].clone();
        hurt(&mut disk, name, *how, &mut rng);
        hurts.fetch_add(usize::from(disk != stores[*s]), Ordering::Relaxed);
        for index in ["kept", "gone", "damaged"] {
            let mut disk = disk.clone();
            match index {
                "gone" => _ = disk.0.remove("index"),
                "damaged" => hurt(&mut disk, "index", HURTS[i % HURTS.len()], &mut rng),
                _ => {}
            }
            let folder = Folder::new();
            disk.0.iter().for_each(|(name, bytes)| folder.write(name, bytes));
            for command in &commands {
                let words: Vec<&str> = command[1..].iter().map(|w| &**w).collect();
                // this compares every file and folder before and after
                let said = folder.run(&command[0], &words);
                assert!(said.code <= 2, "store {s}, {name}, {how:?}, index {index}: {command:?} {said:?}");
                damaged.fetch_add(usize::from(command[0] == "check" && said.code == 1), Ordering::Relaxed);
                runs.fetch_add(1, Ordering::Relaxed);
            }
            // and what the store itself does to the same disk, or this test would say nothing
            let files = SimFiles::from_disk(disk.clone(), false);
            let Ok((store, _)) = open_as(&files, 1, settings()) else { continue };
            opened.fetch_add(1, Ordering::Relaxed);
            let now = files.disk();
            by_open.fetch_add(usize::from(now != disk), Ordering::Relaxed);
            _ = store.check();
            by_check.fetch_add(usize::from(files.disk() != now), Ordering::Relaxed);
        }
    };
    thread::scope(|s| {
        for _ in 0..thread::available_parallelism().map_or(2, |n| n.get()) {
            s.spawn(|| {
                while let Some(i) = Some(next.fetch_add(1, Ordering::Relaxed)).filter(|i| *i < cases.len()) {
                    one(i);
                }
            });
        }
    });
    let disks = cases.len() * 3;
    println!(
        "{runs:?} commands on {disks} disks, {damaged:?} of them damaged by the word of check: none changed. An open of the \
         store changes {by_open:?} of the {opened:?} it opens, and its own check then {by_check:?}. {hurts:?} of {} hurts change something",
        cases.len()
    );
    // the library's check keeps the tool's word
    assert_eq!(by_check.into_inner(), 0);
    assert!(by_open.into_inner() > disks / 4 && damaged.into_inner() > disks / 4 && opened.into_inner() > disks / 2);
    assert!(cases.len() > 500 && hurts.into_inner() > cases.len() / 2);
    assert_eq!(runs.into_inner(), disks * commands.len());
}
