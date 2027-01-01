//! Does the pair of the two logs' ends only grow in every life of a store? Asked for a host that keeps the last one elsewhere, to notice an older state of the files (`design/ceg-store/COPY.md`).
//! **No.** It does as long as nothing that was confirmed is lost: through every kind of work, kills, power cuts where syncs are kept, full disks, tidying, an index made again, and a log that was lost
//! and is begun anew behind what still says how far it went. [`known_where_it_goes_back`] has where it does not.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    files::Files,
    log::{self, Log},
    sim::{Disk, Fault, SimFiles},
    types::Position,
};
use std::sync::Arc;
use store_common::*;

type Ends = (Position, Position);

/// Where the logs on this disk end, for the next one who opens them.
fn ends(disk: Disk, lost_anew: bool) -> Ends {
    let files = Arc::new(SimFiles::from_disk(disk, false));
    let settings = log::Settings { begin_lost_anew: lost_anew, ..settings().log };
    Log::open(files, settings, Default::default()).unwrap().0.covers()
}

fn grew(before: Ends, now: Ends) -> bool {
    now.0 >= before.0 && now.1 >= before.1
}

#[test]
fn it_grows_through_all_work_and_every_cut() {
    let mut cuts = 0;
    for seed in 0..env("SEEDS", 3) {
        let files = any_disk(seed);
        let mut run = Run::new(&files, seed, settings(), None).unwrap();
        let mut known = vec![(files.record().len(), ends(files.disk(), false))];
        for step in 0..60 {
            if step % 7 == 6 {
                // a change that fails, and what follows a failure
                files.fail_at(
                    files.operations() + step,
                    [Fault::Full, Fault::ShortWrite, Fault::Sync][step as usize % 3],
                );
            }
            if run.step().is_err() {
                files.heal();
                run.open_again().unwrap();
            }
            files.heal();
            let now = ends(files.disk(), false);
            assert!(grew(known.last().unwrap().1, now), "seed {seed}, step {step}: {known:?}, then {now:?}");
            known.push((files.record().len(), now));
        }
        let record = files.record();
        for after in (0..=record.len()).step_by(3) {
            let Some((_, before)) = known.iter().rfind(|k| k.0 <= after) else { continue };
            for variant in 0..4 {
                let disk = record.disk(after, variant, &mut seeded(after as u64 * 5 + variant));
                let now = ends(disk, false);
                assert!(grew(*before, now), "seed {seed}, cut after {after}, disk {variant}: {before:?}, then {now:?}");
                cuts += 1;
            }
        }
    }
    assert!(cuts > 1000, "{cuts}");
}

#[test]
fn it_grows_where_a_lost_log_is_begun_anew() {
    let run = worked();
    let disk = run.files.disk();
    let before = ends(disk.clone(), false);
    for lost in ["log-", "own-"] {
        let mut disk = disk.clone();
        disk.0.retain(|name, _| !name.starts_with(lost));
        let now = ends(disk, true);
        assert!(grew(before, now) && now != before, "{lost}: {before:?}, then {now:?}");
    }
}

fn worked() -> Run<'static> {
    let mut run = Run::new(&SimFiles::new(), 1, settings(), None).unwrap();
    (0..41).for_each(|_| run.step().unwrap());
    assert!(ends(run.files.disk(), false).0.segment > 2);
    run
}

/// KNOWN, each a case in which a host would be told of an older state, though the files are the newest there are.
#[test]
fn known_where_it_goes_back() {
    let run = worked();
    // confirmed, and then the process is killed
    for _ in 0..3 {
        run.store().put(&[put(1 + run.files.operations())]).unwrap();
    }
    let disk = run.files.disk();
    let before = ends(disk.clone(), false);

    // 1. What was confirmed last is damaged before the next open, with the one place of `confirmed` that says it, and the index is gone: cut off as never confirmed.
    let mut hurt = disk.clone();
    hurt.0.remove("index");
    let files = SimFiles::from_disk(hurt, false);
    let last = format!("log-{:08}", before.0.segment);
    assert!(files.damage(&last, u64::from(before.0.offset) - 12, 1));
    for place in 0..3 {
        let word = files.disk().0["confirmed"][place * 512..][..32].to_vec();
        let n = |i: usize| u32::from_le_bytes(word[i..i + 4].try_into().unwrap());
        if (n(12), n(16)) == (before.0.segment, before.0.offset) {
            files.damage("confirmed", place as u64 * 512 + 16, 1);
        }
    }
    let now = ends(files.disk(), false);
    assert!(now.0 < before.0, "{before:?}, then {now:?}");

    // 2. A log is lost, and with it what says how far it went.
    let mut gone = disk.clone();
    gone.0.retain(|name, _| {
        !name.starts_with("log-") && !["newest-log", "confirmed", "index", "tidying"].contains(&&name[..])
    });
    assert!(ends(gone, true).0 < before.0);

    // 3. All is lost, or the folder is another one: a new store, with another salt.
    assert!(ends(Disk::default(), false).0 < before.0);

    // 4. Where syncs are not kept a power cut takes what was confirmed.
    let record = run.files.record();
    let synced_less = record.disk(record.len() - 1, 0, &mut seeded(1));
    let mut older = disk;
    older.0.insert(last.clone(), synced_less.0[&last].clone());
    let cut = Arc::make_mut(older.0.get_mut(&last).unwrap());
    cut.truncate(cut.len() - 200);
    older.0.retain(|name, _| name != "index" && name != "confirmed");
    assert!(ends(older, false).0 < before.0);
}

fn put(n: u64) -> ceg_store::types::Put<'static> {
    ceg_store::types::Put {
        statement: id(1 << 50 | n),
        row: id(1 << 50 | n),
        first_held: 1,
        bytes: b"\0\0\0\0some words",
    }
}

/// That it grows does not show an older state for long: a copy that was put back and worked on is past the one a host kept. So it says something only right at the open.
#[test]
fn an_older_state_that_works_on_overtakes() {
    let mut run = worked();
    let old = run.files.disk();
    run.put_one().unwrap();
    let kept = ends(run.files.disk(), false);
    assert!(!grew(kept, ends(old.clone(), false)));
    let back = SimFiles::from_disk(old, false);
    let (s, _) = open(&back).unwrap();
    for n in 0..60 {
        s.put(&[put(n)]).unwrap();
        s.change(&[log::Change { space: 1, key: b"n", value: Some(&[n as u8; 200]) }]).unwrap();
    }
    assert!(grew(kept, ends(back.disk(), false)));
    assert!(back.names("").unwrap().is_some());
}
