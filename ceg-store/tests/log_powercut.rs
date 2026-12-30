//! The power is cut after every operation of a random workload, with later writes there, missing or torn;
//! and once more after an operation of the opening that follows. `CUTS=100000 cargo test --release
//! --test log_powercut` runs more than the usual number.
//!
//! What is left must be exactly what was there before the step that was cut, or exactly what is there after
//! it, down to every byte. This one comparison finds lost rows, wrong bytes, half commits, and erased rows
//! that are back; the files are looked through for text beside it.
mod log_common;
use log_common::*;

/// An index as it can be after a cut in the step after `k`: that step flushed it before it began, if it
/// had to, and otherwise some step before.
fn lagging(work: &Work, k: usize, rng: &mut Rng) -> Model {
    let from = work.marks.get(k + 1).unwrap_or(&work.marks[k]).flushed;
    work.marks[from + rng.below(k + 1 - from)].model.clone()
}

/// Open what a power cut left, compare it with what it may be, and use it. Which of the two it was.
fn check(files: &Mem, work: &Work, k: usize, rng: &mut Rng) -> usize {
    let marks = &work.marks;
    let lag = lagging(work, k, rng);
    let say = |what: &str| {
        let next = marks.get(k + 1).map_or("the end", |m| m.what);
        format!("{what}, cut in step {} ({next})", k + 1)
    };
    let (store, damage) = open(files, work.settings, lag).unwrap_or_else(|e| panic!("{}: {e}", say("does not open")));
    let found = content(&store).unwrap_or_else(|e| panic!("{}: {e}", say("does not read")));
    let which = (k..marks.len().min(k + 2)).find(|i| marks[*i].content == found);
    let Some(which) = which else {
        let rows = |c: &Content| c.rows.iter().map(|(n, r)| (*n, r.4.is_some())).collect::<Vec<_>>();
        panic!("{}: {:?} is not {:?}", say("wrong"), rows(&found), rows(&marks[k].content));
    };
    assert_eq!(damage, [], "{}", say("damage"));
    if let Some(t) = left_over(&files.image(), &found) {
        panic!("{}: {t}", say("text is left"));
    }
    same(&made_again(&store.0).unwrap(), &store.1);
    let two = files
        .image()
        .iter()
        .filter(|(n, f)| n.ends_with("-b") && !f.is_empty())
        .any(|(n, _)| files.image().get(&n.replace("-b", "")).is_some_and(|f| !f.is_empty()));
    assert!(!two, "{}", say("a segment has two files"));
    which
}

/// It goes on: some steps from what was found, compared after each.
fn use_it(files: &Mem, work: &Work, which: usize, seed: u64) {
    let mut w = Work::go_on(files.clone(), work.settings, seed, &work.marks[which].content);
    for _ in 0..3 {
        w.step().unwrap();
    }
    w.check();
}

#[test]
fn cuts_1() {
    cuts(0);
}
#[test]
fn cuts_2() {
    cuts(1);
}
#[test]
fn cuts_3() {
    cuts(2);
}
#[test]
fn cuts_4() {
    cuts(3);
}

/// A quarter of them, so that the four run at once.
fn cuts(part: u64) {
    let want: u64 = std::env::var("CUTS").map_or(6_000, |c| c.parse().unwrap()) / 4;
    let (mut cuts, mut again, mut lost, mut seed) = (0, 0, 0, part << 32);
    let mut by_step = std::collections::BTreeMap::new();
    while cuts < want {
        seed += 1;
        let mut work = Work::new(Mem::default(), SETTINGS, seed);
        for _ in 0..45 {
            work.step().unwrap();
        }
        let (trace, mut disk, mut rng) = (work.files.trace(), Disk::default(), Rng(seed ^ 0xc07));
        for n in 0..=trace.len() {
            if n > 0 {
                disk.run(&trace[n - 1]);
            }
            // the last step that was confirmed by then
            let k = work.marks.iter().rposition(|m| m.op <= n).unwrap();
            for cut in [Cut::All, Cut::None, Cut::Torn, Cut::Torn] {
                cuts += 1;
                *by_step.entry(work.marks.get(k + 1).map_or("the end", |m| m.what)).or_insert(0) += 1;
                let image = disk.image(cut, &mut rng);
                lost += usize::from(image != disk.image(Cut::All, &mut rng));
                let files = Mem::from(image.clone());
                let which = check(&files, &work, k, &mut rng);
                if rng.below(8) == 0 {
                    use_it(&files, &work, which, rng.next());
                }
                // cut the power again while that was opened
                let opening = Mem::from(image.clone());
                open(&opening, SETTINGS, lagging(&work, k, &mut rng)).unwrap();
                let ops = opening.trace();
                if !ops.is_empty() {
                    again += 1;
                    let mut disk = Disk::from(image);
                    ops[..rng.below(ops.len() + 1)].iter().for_each(|op| disk.run(op));
                    let cut = [Cut::All, Cut::None, Cut::Torn][rng.below(3)];
                    check(&Mem::from(disk.image(cut, &mut rng)), &work, k, &mut rng);
                }
            }
        }
    }
    println!("{cuts} power cuts in {} workloads, and {again} more while opening: {by_step:?}", seed & 0xffff_ffff);
    // each of them, so that none is a loop over nothing
    assert!(cuts >= want && again > cuts / 2 && by_step.len() > 9, "{cuts} {again} {by_step:?}");
    assert!(lost as u64 > cuts / 4, "{lost} of {cuts} took something away");
}

/// Once an open has answered, that is confirmed as well: the next power cut does not take it back. After a
/// sync that failed, the bytes are there to be read and are not on the disk.
#[test]
fn what_an_open_has_shown_stays() {
    let mut lost = 0;
    for seed in 0..40 {
        for n in 0..60 {
            let mut w = Work::new(Mem::default(), SETTINGS, seed);
            w.files.fail(Fault::FailedSync, n);
            while w.marks.len() < 45 && w.step().is_ok() {}
            if !w.files.heal() {
                continue;
            }
            lost += 1;
            w.store = None;
            let last = w.marks.last().unwrap();
            let (store, _) = open(&w.files, SETTINGS, last.model.clone()).unwrap();
            let seen = content(&store).unwrap();
            assert!(seen == last.content || seen == *w.wanted(), "seed {seed}, sync {n}");
            drop(store);
            let mut disk = Disk::default();
            w.files.trace().iter().for_each(|op| disk.run(op));
            let files = Mem::from(disk.image(Cut::None, &mut Rng(1)));
            let (store, _) = open(&files, SETTINGS, last.model.clone()).unwrap();
            assert_eq!(content(&store).unwrap(), seen, "seed {seed}, sync {n}");
            assert_eq!(left_over(&files.image(), &seen), None, "seed {seed}, sync {n}");
        }
    }
    println!("{lost} failed syncs");
    assert!(lost > 1000);
}
