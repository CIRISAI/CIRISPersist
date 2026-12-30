//! An index that does not belong to this log as it is: both began as the same store, and then went on differently. So a part of a folder that was copied leaves
//! it, and a volume that loses what was synced. The store may believe it only if it says the same as one that is made from this log; else it makes it again.
//!
//! What tells them apart is the place up to which the index goes: in the other log a record goes over it. Where by chance a commit ends just there in both
//! nothing tells, and that is counted by itself.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    log::Change,
    sim::{Disk, SimFiles},
    types::Put,
};
use store_common::*;

/// One way of going on: some commits of these sizes, statements and facts.
fn go_on(from: &Disk, name: u8, sizes: &[usize]) -> Disk {
    let files = SimFiles::from_disk(from.clone(), false);
    let (s, _) = open(&files).unwrap();
    for (i, size) in sizes.iter().enumerate() {
        let id = [name, i as u8].repeat(16).try_into().unwrap();
        let bytes = statement(&[1], &[2], 1, 1, &vec![name; *size]);
        s.put(&[Put { statement: id, row: id, first_held: 1, bytes: &bytes }]).unwrap();
        s.change(&[Change { space: 1, key: &[b'k', i as u8], value: Some(&vec![name; *size]) }]).unwrap();
    }
    s.flush().unwrap();
    s.note_the_end().unwrap();
    std::mem::forget(s);
    files.disk()
}

/// Whether a commit ends at the index's place, by the bytes of this disk. Right before an end record none does, though a record begins there.
fn is_a_border(disk: &Disk, log: &str, place: (u32, u32)) -> bool {
    let name = format!("{log}{:08}", place.0);
    let Some(bytes) = disk.0.get(&name) else { return false };
    let at = place.1 as usize;
    at == 1024 || raw_records(&name, bytes).iter().any(|r| r.kind == 7 && r.to == at)
}

#[test]
fn an_index_of_another_way_on_is_believed_only_if_it_says_the_same() {
    let files = SimFiles::new();
    let mut run = Run::new(&files, 1, settings(), None).unwrap();
    (0..40).for_each(|_| run.step().unwrap());
    run.store().flush().unwrap();
    drop(run);
    let common = files.disk();
    let mut rng = seeded(5);
    let mut sizes = |most: u64| -> Vec<usize> { (0..1 + rng.below(most)).map(|_| rng.below(700) as usize).collect() };
    // disks; the place is no border there; those where it was believed; and by chance it is one
    let (mut disks, mut no_border, mut believed, mut by_chance) = (0, 0, vec![], 0);
    for _ in 0..env("CUTS", 1500) {
        let (a, b) = (go_on(&common, b'A', &sizes(4)), go_on(&common, b'B', &sizes(6)));
        let mut mixed = b.clone();
        mixed.0.insert("index".to_owned(), a.0["index"].clone());
        let index = settings().open_index(SimFiles::from_disk(mixed.clone(), false)).unwrap();
        let (s, f, _) = ceg_store::index::Index::covers(&index);
        drop(index);
        let place = [("log-", (s.segment, s.offset)), ("own-", (f.segment, f.offset))];
        let (kept, opening) = open(&SimFiles::from_disk(mixed.clone(), false)).unwrap();
        let (made, _) = open(&without_index(mixed.clone())).unwrap();
        disks += 1;
        let same = lists(&kept).unwrap() == lists(&made).unwrap() && content(&kept).unwrap() == content(&made).unwrap();
        let border = place.iter().all(|(log, p)| is_a_border(&mixed, log, *p));
        if !border {
            no_border += 1;
            if !opening.index_made_again {
                believed.push(format!("{place:?}: it says the same: {same}"));
            }
        } else if !same {
            by_chance += 1;
        }
    }
    println!("{disks} disks; on {no_border} no commit ends at the index's place, believed all the same {}; by chance a border, and it says something else {by_chance}: {:?}", believed.len(), believed.first());
    assert!(no_border * 2 > disks, "{no_border} of {disks}");
    assert!(believed.is_empty(), "{} {:?}", believed.len(), believed.first());
}
