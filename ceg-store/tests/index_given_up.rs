//! An index that is given up is asked for the facts that it has and the log has not (`lost_names` in `src/store/mod.rs`). Here the
//! log of facts is whole, and the index goes for another reason. Then no fact may read "damaged" that is there, none that was
//! deleted may be named, and nobody may say that facts are lost, neither this open nor a note that it leaves for a later one.
//!
//! The one exception is an older index that somebody put back by hand: what was removed since, and whose removal the log has tidied
//! away, is named again and reads "damaged". The test has to show that it was there when that index was written.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    sim::{Disk, SimFiles},
    store::Opening,
    Error,
};
use std::{collections::BTreeMap, sync::Arc};
use store_common::*;

/// The facts and the pieces of a moment, and nothing of the statements.
fn own(names: &Names) -> Names {
    names.iter().filter(|(n, _)| n[0] != b'r').map(|(n, v)| (n.clone(), v.clone())).collect()
}

/// What is wrong with the facts that this open shows, and how many are named that were removed since the index was written:
/// `then` is what had been there up to that moment.
fn wrong(s: &Sim, opening: &Opening, truth: &Names, then: &Names) -> (Option<String>, u64) {
    let named: Vec<_> = SPACES
        .iter()
        .flat_map(|sp| s.facts(*sp, &[], usize::MAX).unwrap().into_iter().map(|k| fact_name(*sp, &k)))
        .chain(s.pieces(&[0; 32], usize::MAX).unwrap().iter().map(piece_name))
        .collect();
    let (removed, more): (Vec<_>, Vec<_>) = named
        .iter()
        .filter(|n| !truth.contains_key(*n))
        .partition(|n| opening.index_made_again && then.contains_key(*n) && reads_damaged(s, n));
    // `content` leaves out what reads "damaged"
    let shown = own(&content(s).unwrap());
    let not_right: Vec<_> = truth.iter().filter(|(n, v)| shown.get(*n) != Some(*v)).map(|(n, _)| n).collect();
    // the open says how many names the index gave that the log has not
    let said = opening.facts_named == removed.len();
    let bad = !more.is_empty() || !not_right.is_empty() || opening.facts_lost || !said;
    let bad = bad.then(|| {
        format!(
            "facts_lost {}, facts_named {} for {}, {} named that are not there, {} there that do not read right",
            opening.facts_lost,
            opening.facts_named,
            removed.len(),
            more.len(),
            not_right.len()
        )
    });
    (bad, removed.len() as u64)
}

fn reads_damaged(s: &Sim, name: &[u8]) -> bool {
    match name[0] {
        b'f' => matches!(s.fact(u16::from_be_bytes([name[1], name[2]]), &name[3..]), Err(Error::Damaged { .. })),
        _ => matches!(s.read_piece(&name[1..].try_into().unwrap(), 0, usize::MAX), Err(Error::Damaged { .. })),
    }
}

/// A note for later opens that facts are lost.
fn note(files: &SimFiles) -> Option<String> {
    let disk = files.disk();
    let is = |(n, b): &(&String, &Arc<Vec<u8>>)| n.starts_with("facts-") && !b.is_empty();
    disk.0.iter().find(is).map(|(n, _)| n.clone())
}

const OLDER: &str = "an index of some steps before";

#[test]
fn a_whole_log_of_facts_loses_none_with_its_index() {
    // how many disks, how many whose index was made again, and what was wrong
    let mut seen = BTreeMap::<&str, (u64, u64, Vec<String>)>::new();
    let mut removed = 0;
    for seed in 1..=env("SEEDS", 3) {
        let files = SimFiles::new();
        let mut run = Run::new(&files, seed, settings(), None).unwrap();
        let mut ever = Names::new();
        let mut index_before: Option<(Vec<u8>, Names)> = None;
        for step in 0..60 {
            run.step().unwrap();
            let (disk, truth) = (files.disk(), own(&run.truth.names()));
            ever.extend(truth.clone());
            let len = disk.0["index"].len();
            let mut rng = seeded(seed << 16 | step);
            let mut scenes: Vec<(&str, Disk, u64)> = vec![("a new rule", disk.clone(), 3)];
            let mut add = |what, change: &mut dyn FnMut(&mut Disk)| {
                let mut disk = disk.clone();
                change(&mut disk);
                scenes.push((what, disk, 1));
            };
            for _ in 0..3 {
                let at = 8192 + rng.below(len as u64 - 8192) as usize;
                add("a damaged block", &mut |d| Arc::make_mut(d.0.get_mut("index").unwrap())[at] ^= 1 << (at % 8));
            }
            add("both heads damaged", &mut |d| {
                let b = Arc::make_mut(d.0.get_mut("index").unwrap());
                (b[40], b[4096 + 40]) = (!b[40], !b[4096 + 40]);
            });
            let logs: Vec<String> = disk.0.keys().filter(|n| n.starts_with("log-0")).cloned().collect();
            let gone = logs[rng.below(logs.len() as u64) as usize].clone();
            add("a segment of statements gone", &mut |d| _ = d.0.remove(&gone));
            add("a statement damaged", &mut |d| {
                let b = Arc::make_mut(d.0.get_mut(&gone).unwrap());
                let last = b.iter().rposition(|x| *x != 0).unwrap();
                b[1024.min(last)..=last.min(1200)].fill(7);
            });
            if let Some((b, _)) = &index_before {
                add(OLDER, &mut |d| _ = d.0.insert("index".into(), Arc::new(b.clone())));
            }
            for (what, disk, rule) in scenes {
                let files = SimFiles::from_disk(disk, false);
                // a damaged block can be found by the first read alone. That is an error once, and the next open makes the index again
                let (s, opening) = match open_as(&files, rule, settings()) {
                    Ok((s, o)) if content(&s).is_ok() && lists(&s).is_ok() => (s, o),
                    Ok((s, _)) => {
                        drop(s);
                        open_as(&files, rule, settings()).unwrap()
                    }
                    // nothing of the statements is left
                    Err(e) => {
                        assert!(what.contains("statement"), "{what}: {e}");
                        continue;
                    }
                };
                let one = seen.entry(what).or_default();
                one.0 += 1;
                one.1 += u64::from(opening.index_made_again || opening.index_broke.is_some());
                let now = Names::new();
                let then = index_before.as_ref().filter(|_| what == OLDER).map_or(&now, |b| &b.1);
                let (mut bad, more) = wrong(&s, &opening, &truth, then);
                removed += u64::from(more > 0);
                if more == 0 {
                    // nor at the next open, with that index gone too
                    bad = bad.or_else(|| note(&files).map(|n| format!("the note {n}")));
                    drop(s);
                    let (s, opening) = open_as(&without_index(files.disk()), rule, settings()).unwrap();
                    bad = bad.or_else(|| wrong(&s, &opening, &truth, &now).0.map(|w| format!("one open later: {w}")));
                }
                one.2.extend(bad.map(|w| format!("seed {seed}, step {step}: {w}")));
            }
            if step % 7 == 0 {
                // its last flush can be some steps before
                index_before = Some((disk.0["index"].to_vec(), ever.clone()));
            }
        }
    }
    for (what, (disks, again, bad)) in &seen {
        println!(
            "{what}: {disks} disks, {again} indexes made again, {} wrong: {:?}",
            bad.len(),
            &bad[..bad.len().min(3)]
        );
    }
    println!("{removed} with an older index name something that was removed since");
    // none under fifteen shifts and 7 under one
    assert!(removed <= 6 * env("SEEDS", 3), "{removed}");
    assert!(seen.values().all(|s| s.2.is_empty()));
    // every index goes with a new rule or without a head; of the others some
    let goes = |what: &str| ["a new rule", "both heads damaged"].contains(&what);
    assert_eq!(seen.len(), 6);
    assert!(seen.iter().all(|(what, s)| if goes(what) { s.0 == s.1 } else { s.1 > 0 }), "too few indexes went");
}
