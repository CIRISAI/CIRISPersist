//! What the simulated disk says a power cut and a fault leave.
use ceg_store::{
    files::{File, Files},
    sim::{Fault, Rng, SimFiles},
    Error,
};
use std::collections::BTreeSet;

/// Every different content of `name` that 2,000 cuts after `after` operations leave. `None`: no such file.
fn left(files: &SimFiles, after: usize, name: &str) -> BTreeSet<Option<Vec<u8>>> {
    let (record, mut rng) = (files.record(), Rng(3));
    (0..2_000).map(|v| record.disk(after, v, &mut rng).0.get(name).map(|c| c.to_vec())).collect()
}

fn now(files: &SimFiles, name: &str) -> BTreeSet<Option<Vec<u8>>> {
    left(files, files.record().len(), name)
}

fn only(content: &[u8]) -> BTreeSet<Option<Vec<u8>>> {
    BTreeSet::from([Some(content.to_vec())])
}

#[test]
fn a_synced_write_stays_and_every_later_one_may_go() {
    let files = SimFiles::new();
    let f = files.open("a", true).unwrap().unwrap();
    f.write_at(b"one", 0).unwrap();
    assert_eq!(now(&files, "a"), BTreeSet::from([Some(vec![]), Some(vec![0; 3]), Some(b"one".to_vec())]));
    f.sync().unwrap();
    assert_eq!(now(&files, "a"), only(b"one"));
    // a write over it in one sector is there or not, never in part
    f.write_at(b"two", 0).unwrap();
    assert_eq!(now(&files, "a"), BTreeSet::from([Some(b"one".to_vec()), Some(b"two".to_vec())]));
    f.truncate(1).unwrap();
    assert!(now(&files, "a").contains(&Some(b"o".to_vec())), "the truncate without the write");
    // the sync of another file does not help
    files.open("b", true).unwrap().unwrap().sync().unwrap();
    assert!(now(&files, "a").len() > 1);
    f.sync().unwrap();
    assert_eq!(now(&files, "a"), only(b"t"));
    // an earlier operation can be the one that is missing
    f.truncate(0).unwrap();
    f.write_at(b"!", 1).unwrap();
    assert!(now(&files, "a").contains(&Some(b"t!".to_vec())), "the write without the truncate");
}

#[test]
fn a_write_is_torn_into_its_sectors() {
    let files = SimFiles::new();
    let f = files.open("a", true).unwrap().unwrap();
    f.write_at(&[1; 1536], 0).unwrap();
    f.sync().unwrap();
    f.write_at(&[2; 1536], 0).unwrap();
    let left = now(&files, "a");
    // each of the three sectors is old or new by itself: all eight mixes, and nothing within a sector
    assert_eq!(left.len(), 8);
    for c in left.iter().flatten() {
        assert!(c.chunks(512).all(|s| s.iter().all(|b| *b == s[0])));
    }
}

#[test]
fn a_new_entry_and_a_deleted_one() {
    let files = SimFiles::new();
    let f = files.open("d/a", true).unwrap().unwrap();
    f.write_at(b"x", 0).unwrap();
    f.sync().unwrap();
    // operation 1 made the file, 2 made its entry safe
    assert_eq!(left(&files, 0, "d/a"), BTreeSet::from([None]));
    assert_eq!(left(&files, 1, "d/a"), BTreeSet::from([None, Some(vec![])]));
    assert_eq!(left(&files, 2, "d/a"), only(b""));
    files.delete("d/a").unwrap();
    assert_eq!(now(&files, "d/a"), BTreeSet::from([None, Some(b"x".to_vec())]));
    // a new file in another folder does not make the delete safe, one in the same folder does
    files.open("e", true).unwrap();
    assert_eq!(now(&files, "d/a").len(), 2);
    files.open("d/b", true).unwrap();
    assert_eq!(now(&files, "d/a"), BTreeSet::from([None]));

    let files = SimFiles::new().deletes_are_safe();
    files.open("a", true).unwrap();
    files.delete("a").unwrap();
    assert_eq!(now(&files, "a"), BTreeSet::from([None]));

    // an entry that is never safe can go even when the file was synced
    let files = SimFiles::new().entries_are_not_safe();
    files.open("a", true).unwrap().unwrap().sync().unwrap();
    assert!(now(&files, "a").contains(&None));
}

#[test]
fn a_sync_after_a_failed_one_does_not_bring_back_what_it_lost() {
    let files = SimFiles::new();
    let f = files.open("a", true).unwrap().unwrap();
    f.write_at(b"one", 0).unwrap();
    files.fail_at(files.operations(), Fault::Sync);
    assert!(matches!(f.sync(), Err(Error::Io(_))));
    f.write_at(b"!", 3).unwrap();
    f.sync().unwrap();
    // the process reads what it wrote, and the disk may not have it
    let mut b = [0; 4];
    assert_eq!((f.read_at(&mut b, 0).unwrap(), &b), (4, b"one!"));
    assert!(now(&files, "a").contains(&Some(b"\0\0\0!".to_vec())));
    assert!(now(&files, "a").contains(&Some(b"one!".to_vec())));
}

#[test]
fn an_entry_whose_sync_failed_is_tried_again() {
    let files = SimFiles::new();
    files.fail_at(0, Fault::Sync);
    assert!(files.open("d/a", true).is_err());
    assert_eq!(now(&files, "d/a").len(), 2);
    files.open("d/a", true).unwrap().unwrap();
    assert_eq!(now(&files, "d/a"), only(b""));
}

#[test]
fn a_full_disk_and_a_short_write() {
    let files = SimFiles::new();
    let f = files.open("a", true).unwrap().unwrap();
    f.write_at(&[1; 100], 0).unwrap();
    files.set_free(Some(10));
    assert_eq!(files.free_space().unwrap(), Some(10));
    assert!(matches!(f.write_at(&[2; 50], 90), Err(Error::Full)));
    // what fits of it is there, and over what is there one can still write
    assert_eq!((f.size().unwrap(), files.free_space().unwrap()), (110, Some(0)));
    f.write_at(&[3; 110], 0).unwrap();
    assert!(matches!(f.truncate(111), Err(Error::Full)));
    assert!(matches!(files.open("b", true), Err(Error::Full)));
    assert!(files.open("b", false).unwrap().is_none());
    f.truncate(60).unwrap();
    assert_eq!(files.free_space().unwrap(), Some(50));
    files.delete("a").unwrap();
    assert_eq!(files.free_space().unwrap(), Some(110));
    files.set_free(None);

    let f = files.open("c", true).unwrap().unwrap();
    // it waits for the first write
    files.fail_at(0, Fault::ShortWrite);
    f.sync().unwrap();
    assert!(matches!(f.write_at(&[1; 100], 0), Err(Error::Io(_))));
    assert_eq!(f.size().unwrap(), 50);
    f.write_at(&[1; 100], 0).unwrap();
    // a wild offset is an error, not all of the memory
    assert!(matches!(f.write_at(b"x", u64::MAX), Err(Error::Full)));
    assert_eq!(f.read_at(&mut [0; 8], u64::MAX).unwrap(), 0);
}

#[test]
fn a_flipped_bit_in_a_read_and_one_on_the_disk() {
    let files = SimFiles::new();
    let f = files.open("a", true).unwrap().unwrap();
    f.write_at(&[0; 4], 0).unwrap();
    files.flip_in_read(1, 9);
    let read = || {
        let mut b = [0; 4];
        f.read_at(&mut b, 0).unwrap();
        b
    };
    assert_eq!([read(), read(), read()], [[0; 4], [0, 2, 0, 0], [0; 4]]);
    assert!(files.damage("a", 3, 0));
    assert_eq!([read(), read()], [[0, 0, 0, 1]; 2]);
    assert!(!files.damage("a", 4, 0) && !files.damage("b", 0, 0));
}

/// `Files::open` gives no file whose name is not safe, also one that a killed process made.
#[test]
fn a_file_of_a_killed_process_is_safe_once_it_is_opened() {
    let first = SimFiles::new();
    first.open("d/old", true).unwrap();
    let before = first.operations() as usize;
    first.open("d/a", true).unwrap();
    for create in [true, false] {
        // killed after the file was made and before its folder was synced
        let files = first.record().killed(before + 1);
        assert_eq!(now(&files, "d/a"), BTreeSet::from([None, Some(vec![])]));
        let f = files.open("d/a", create).unwrap().unwrap();
        assert_eq!(now(&files, "d/a"), only(b""), "create {create}");
        f.write_at(b"x", 0).unwrap();
        f.sync().unwrap();
        assert_eq!(now(&files, "d/a"), only(b"x"), "create {create}");
        // where that sync fails there is no file, and the next open tries again
        let files = first.record().killed(before + 1);
        files.fail_at(files.operations(), Fault::Sync);
        assert!(files.open("d/a", create).is_err());
        assert_eq!(now(&files, "d/a").len(), 2);
        files.open("d/a", create).unwrap().unwrap();
        assert_eq!(now(&files, "d/a"), only(b""));
    }
}

/// What a killed process wrote can be read, and is safe only after a sync: anybody's sync of that file.
#[test]
fn a_sync_makes_safe_what_a_killed_process_wrote() {
    let first = SimFiles::new();
    first.open("a", true).unwrap().unwrap().write_at(b"x", 0).unwrap();
    let files = first.record().killed(first.operations() as usize);
    let f = files.open("a", false).unwrap().unwrap();
    let mut b = [0];
    assert_eq!((f.read_at(&mut b, 0).unwrap(), &b), (1, b"x"));
    assert!(now(&files, "a").len() > 1);
    f.sync().unwrap();
    assert_eq!(now(&files, "a"), only(b"x"));
}

/// The other kind of host: no folder can be synced, and a name is safe when its file was synced.
#[test]
fn where_a_name_is_safe_with_its_file() {
    let first = SimFiles::new().names_by_file();
    let f = first.open("d/a", true).unwrap().unwrap();
    assert_eq!(now(&first, "d/a"), only(b""));
    let all = first.operations() as usize;
    // killed after the file was made and before it was synced
    let killed = || first.record().killed(all - 1);
    let lost = BTreeSet::from([None, Some(vec![])]);
    // opened to rely on it: safe, and synced once
    let files = killed();
    files.open("d/a", true).unwrap().unwrap();
    assert_eq!(now(&files, "d/a"), only(b""));
    let done = files.operations();
    files.open("d/a", true).unwrap().unwrap();
    assert_eq!(files.operations(), done);
    // only read: as it was left, with no sync, and safe with the first sync of the file
    let files = killed();
    let done = files.operations();
    let g = files.open("d/a", false).unwrap().unwrap();
    assert_eq!((files.operations(), now(&files, "d/a")), (done, lost.clone()));
    // the sync of another file, or a new one in the folder, does not help
    files.open("d/b", true).unwrap().unwrap().sync().unwrap();
    assert_eq!(now(&files, "d/a"), lost);
    g.write_at(b"x", 0).unwrap();
    g.sync().unwrap();
    assert_eq!(now(&files, "d/a"), only(b"x"));
    // where the first sync failed, reading tries again
    let files = SimFiles::new().names_by_file();
    files.fail_at(0, Fault::Sync);
    assert!(files.open("d/a", true).is_err());
    assert_eq!(now(&files, "d/a"), lost);
    files.open("d/a", false).unwrap().unwrap();
    assert_eq!(now(&files, "d/a"), only(b""));
    // a deleted file may be back for good, but not over a new one of its name that is safe
    f.write_at(b"old", 0).unwrap();
    f.sync().unwrap();
    first.delete("d/a").unwrap();
    first.open("d/b", true).unwrap();
    assert_eq!(now(&first, "d/a"), BTreeSet::from([None, Some(b"old".to_vec())]));
    first.open("d/a", true).unwrap();
    assert_eq!(now(&first, "d/a"), only(b""));
}

/// What a listing says and does not say: a safe name is in it, and one that is not safe or came back may be.
#[test]
fn the_names_in_a_folder_after_a_cut() {
    let files = SimFiles::new();
    let list = |f: &SimFiles, folder| f.names(folder).unwrap().unwrap();
    files.open("d/safe", true).unwrap();
    files.open("d/gone", true).unwrap();
    files.delete("d/gone").unwrap();
    assert_eq!((list(&files, ""), list(&files, "d")), (vec!["d".into()], vec!["safe".to_string()]));
    assert!(list(&files, "e").is_empty() && files.names("d/safe").is_err());
    // the delete is not safe, and the next file is made but not safe yet
    let before = files.operations() as usize;
    files.open("d/new", true).unwrap();
    let (record, mut rng) = (files.record(), Rng(5));
    let mut seen = BTreeSet::new();
    for v in 0..200 {
        let left = SimFiles::from_disk(record.disk(before + 1, v, &mut rng), false);
        let names = list(&left, "d");
        assert!(names.contains(&"safe".into()), "{names:?}");
        seen.extend(names);
    }
    assert_eq!(seen, ["gone", "new", "safe"].map(String::from).into());
    // a process that was killed there: the file it made is listed, and gone after a cut if nobody opened it
    let killed = record.killed(before + 1);
    assert_eq!(list(&killed, "d"), ["new", "safe"]);
    assert!(now(&killed, "d/new").contains(&None));
}
