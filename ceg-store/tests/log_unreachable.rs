//! What no index can name is in no file: nobody could erase it.
mod log_common;
use ceg_store::{
    files::{Durability, Files},
    index::MemoryIndex,
    log::{Change, Settings},
    sim::{Disk as SimDisk, Rng as SimRng, SimFiles},
    store::{Store as TheStore, Unrecorded},
    types::{Id, Position, Put},
    Error,
};
use log_common::*;
use std::sync::Arc;

fn text(i: u8) -> Vec<u8> {
    [&[0; 11][..], format!("the text of row {i:03}").as_bytes(), &[i; 700]].concat()
}

fn is_there(files: &Image, i: u8) -> bool {
    let tag = format!("the text of row {i:03}");
    files.values().any(|f| f.windows(tag.len()).any(|w| w == tag.as_bytes()))
}

/// Rows 0 to 13 in three segments, and a fact.
fn full() -> (Mem, Model) {
    let files = Mem::default();
    let (mut log, mut m) = open(&files, SETTINGS, Model::default()).unwrap().0;
    for i in 0..14 {
        m.add(
            &log.put(&[Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &text(i) }], &TestRule).unwrap(),
        );
    }
    m.add(&log.change(&[Change { space: 1, key: b"a", value: Some(b"b") }], &|_, _| Ok(None)).unwrap());
    assert_eq!(m.covers.0.segment, 3);
    (files, m)
}

fn file(p: ceg_store::types::At) -> String {
    format!("log-{:08}", p.segment)
}

/// A head has one wrong bit and the index is gone. The open tells of it and the text is in no file, in the first
/// segment and in the last. With the index the row can still be erased, and is not touched before that.
#[test]
fn a_damaged_head_takes_its_text_with_it() {
    let (files, m) = full();
    let last = *m.rows.keys().max().unwrap();
    for n in [2, last - 1] {
        let (at, i) = (m.rows[&n].at, n as u8 - 1);
        let mut image = files.image();
        image.get_mut(&file(at)).unwrap()[at.offset as usize + 60] ^= 1;
        let kept = Mem::from(image.clone());
        let mut s = open(&kept, SETTINGS, m.clone()).unwrap().0;
        assert!(is_there(&kept.image(), i));
        s.1.add(&s.0.erase(&[i; 32], &[at], &TestRule).unwrap());
        assert!(!is_there(&kept.image(), i));
        let files = Mem::from(image);
        for time in 0..2 {
            let ((log, now), damage) = open(&files, SETTINGS, Model::default()).unwrap();
            assert!(damage.iter().any(|d| d.file == file(at) && d.at == at.offset.into()), "{time}: {damage:?}");
            assert_eq!(now.rows.len(), 13, "{time}");
            assert!(now.rows.values().all(|e| log.statement(e.at, &e.statement).is_ok()));
            assert!(!is_there(&files.image(), i) && is_there(&files.image(), i - 1), "{time}");
        }
    }
}

/// The checksum of a head, as this program makes it. It is said here once more, so that a record of another kind can
/// be made.
fn seal(f: &mut [u8], at: usize, segment: u32, kind: u8) {
    let head = u32::from_le_bytes(f[at + 8..at + 12].try_into().unwrap()) as usize;
    let salt = f[24..32].to_vec();
    f[at + 1] = kind;
    let h = &f[at..at + head];
    let parts = [&salt[..], &segment.to_le_bytes(), &(at as u32).to_le_bytes(), &h[..20], &h[40..]].concat();
    let crc = crc32fast::hash(&parts);
    f[at + 20..at + 24].copy_from_slice(&crc.to_le_bytes());
}

/// A record of a kind that this program does not know was written by a newer one. It is told of, and stays as it is.
#[test]
fn a_record_of_a_newer_kind_stays() {
    let (files, m) = full();
    let mut image = files.image();
    let at = m.rows[&2].at;
    let f = image.get_mut(&file(at)).unwrap();
    let same = f.clone();
    seal(f, at.offset as usize, at.segment, 1);
    assert_eq!(*f, same, "the checksum is made as the log makes it");
    seal(f, at.offset as usize, at.segment, 200);
    let files = Mem::from(image.clone());
    for _ in 0..2 {
        let ((mut log, now), damage) = open(&files, SETTINGS, Model::default()).unwrap();
        assert!(damage.iter().any(|d| d.at == at.offset.into()), "{damage:?}");
        assert_eq!(now.rows.len(), 13);
        assert_eq!(files.image()[&file(at)], image[&file(at)]);
        // nor is it left out by a tidying
        let c = log.erase(&[2; 32], &now.voices(&[2; 32]), &TestRule).unwrap();
        assert!(matches!(log.tidy(1, c.covers), Err(Error::Damaged { .. })));
        image = files.image();
    }
}

/// The last file is one of another log. Its salt is taken for that of all, so nothing else can be read; but the files
/// say themselves that they have another one, and are left as they are.
#[test]
fn a_file_of_another_log_costs_no_text() {
    let (files, m) = full();
    let other = Mem::default();
    let settings = Settings { salt: Some(99), ..SETTINGS };
    let (mut log, _) = open(&other, settings, Model::default()).unwrap().0;
    for i in 100..114 {
        let put = Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &text(i) };
        log.put(&[put], &TestRule).unwrap();
    }
    drop(log);
    let mut image = files.image();
    image.insert("log-00000003".into(), other.image()["log-00000003"].clone());
    let files = Mem::from(image);
    let (s, damage) = open(&files, SETTINGS, Model::default()).unwrap();
    assert!(s.1.rows.values().all(|e| e.row[0] >= 100) && !damage.is_empty());
    let early = m.rows.values().filter(|e| e.at.segment < 3).map(|e| e.row);
    assert!(early.map(|row: Id| row[0]).all(|i| is_there(&files.image(), i)));
}

/// A log is lost and begun anew: all of its files go, sound or not, and what comes back later goes again.
#[test]
fn nothing_stays_of_a_lost_log() {
    let (files, _) = full();
    let mut image = files.image();
    for n in 1..=3 {
        image.get_mut(&format!("log-{n:08}")).unwrap()[..1024].fill(0);
    }
    image.get_mut("own-00000001").unwrap()[..1024].fill(0);
    let (old, files) = (image.clone(), Mem::from(image));
    let refused = open(&files, SETTINGS, Model::default()).map(drop);
    assert!(refused.is_err() && files.image() == old, "a refusal changes nothing");
    let word = Settings { begin_lost_anew: true, ..SETTINGS };
    let (mut s, damage) = open(&files, word, Model::default()).unwrap();
    assert!(damage.iter().any(|d| d.file.starts_with("log-")) && damage.iter().any(|d| d.file.starts_with("own-")));
    assert!((0..14).all(|i| !is_there(&files.image(), i)));
    s.1.add(
        &s.0.put(&[Put { statement: [77; 32], row: [77; 32], first_held: 1, bytes: &text(77) }], &TestRule).unwrap(),
    );
    drop(s);
    // a power cut brings the deleted files back
    let mut image = files.image();
    for (name, f) in old.iter().filter(|f| f.0.starts_with("log-") || f.0.starts_with("own-0")) {
        assert!(image.insert(name.clone(), f.clone()).is_none(), "{name}");
    }
    let files = Mem::from(image);
    let (s, damage) = open(&files, SETTINGS, Model::default()).unwrap();
    assert_eq!((s.1.rows.len(), &damage[..]), (1, &[][..]));
    assert!((0..14).all(|i| !is_there(&files.image(), i)) && is_there(&files.image(), 77));
}

/// With the index kept nothing before its place is read, but each file has to be there.
#[test]
fn a_lost_file_is_told_of_with_the_index_kept() {
    let (files, m) = full();
    for n in 1..=2 {
        let mut image = files.image();
        image.remove(&format!("log-{n:08}")).unwrap();
        let (s, damage) = open(&Mem::from(image), SETTINGS, m.clone()).unwrap();
        assert_eq!(s.1.rows.len(), 14);
        assert_eq!(damage.iter().map(|d| &d.file[..]).collect::<Vec<_>>(), [format!("log-{n:08}")]);
    }
    assert!(m.covers > (Position::default(), Position::default()));
}

/// A cut left the mark that says "overwritten" and some of the text behind it.
fn half_overwritten() -> (Mem, Model, Image, Position) {
    let (files, mut m) = full();
    let mut log = open(&files, SETTINGS, m.clone()).unwrap().0 .0;
    m.add(&log.erase(&[1; 32], &m.voices(&[1; 32]), &TestRule).unwrap());
    let before = m.covers.0;
    m.add(&log.erase(&[13; 32], &m.voices(&[13; 32]), &TestRule).unwrap());
    let mut image = files.image();
    let at = m.rows[&2].at;
    let from = (at.offset + at.len) as usize - 300;
    image.get_mut(&file(at)).unwrap()[from..from + 40].copy_from_slice(&[&text(1)[11..], &[1; 40]].concat()[..40]);
    assert!(is_there(&image, 1));
    (files, m, image, before)
}

/// With the index kept nobody reads that segment. The row is erased once more, or the record of the last erasure is
/// damaged and the open looks through all of the log for what it was: both take the rest of the text away.
#[test]
fn a_half_overwritten_text_goes() {
    let (_, m, image, before) = half_overwritten();
    let files = Mem::from(image.clone());
    let mut log = open(&files, SETTINGS, m.clone()).unwrap().0 .0;
    log.erase(&[1; 32], &m.voices(&[1; 32]), &TestRule).unwrap();
    assert!(!is_there(&files.image(), 1), "erased once more");
    // where nothing is left the next record names no place
    let len = |files: &Mem| files.image()["log-00000003"].len();
    let was = len(&files);
    log.erase(&[1; 32], &m.voices(&[1; 32]), &TestRule).unwrap();
    assert_eq!(len(&files) - was, 80 + 56, "a head, the end of the commit, and no place");
    let mut image = image;
    image.get_mut(&format!("log-{:08}", before.segment)).unwrap()[before.offset as usize + 50] ^= 1;
    let files = Mem::from(image);
    let index = Model { covers: (before, m.covers.1), ..m };
    open(&files, SETTINGS, index).unwrap();
    assert!(!is_there(&files.image(), 1), "looked for");
}

/// A segment was tidied and the index has not been told, for the heads that say where two rows went are damaged. The
/// old place of the one is now the place of the other, as damaged as itself. An erasure of the one takes what
/// may be its text, wherever it is.
#[test]
fn a_damaged_place_in_a_tidied_segment() {
    let mut tried = false;
    // the first text goes and all others move by the length of one of them
    for first in (700..1100).step_by(8) {
        let files = Mem::default();
        let (mut log, mut m) = open(&files, SETTINGS, Model::default()).unwrap().0;
        for i in 0..14u8 {
            let mut b = text(i);
            b.resize(if i == 0 { first } else { b.len() }, 0);
            let put = Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &b };
            m.add(&log.put(&[put], &TestRule).unwrap());
        }
        m.add(&log.erase(&[0; 32], &m.voices(&[0; 32]), &TestRule).unwrap());
        let old = m.clone();
        m.add(&log.tidy(1, m.covers.0).unwrap().unwrap());
        if m.rows[&4].at != old.rows[&3].at {
            continue;
        }
        tried = true;
        drop(log);
        let mut image = files.image();
        for n in [3, 4] {
            image.get_mut("log-00000001-b").unwrap()[m.rows[&n].at.offset as usize + 60] ^= 1;
        }
        let files = Mem::from(image);
        let ((mut log, now), _) = open(&files, SETTINGS, old.clone()).unwrap();
        assert_eq!(now.rows[&3].at, old.rows[&3].at, "nobody could say where it went");
        assert!(is_there(&files.image(), 2));
        log.erase(&[2; 32], &now.voices(&[2; 32]), &TestRule).unwrap();
        assert!(!is_there(&files.image(), 2) && is_there(&files.image(), 4));
    }
    assert!(tried);
}

/// A disk of a host that cannot say which files it has.
struct CannotList(Mem);

impl Files for CannotList {
    type File = <Mem as Files>::File;
    fn open(&self, name: &str, create: bool) -> ceg_store::Result<Option<Self::File>> {
        self.0.open(name, create)
    }
    fn delete(&self, name: &str) -> ceg_store::Result<()> {
        self.0.delete(name)
    }
    fn names(&self, _: &str) -> ceg_store::Result<Option<Vec<String>>> {
        Ok(None)
    }
    fn free_space(&self) -> ceg_store::Result<Option<u64>> {
        self.0.free_space()
    }
    fn durability(&self) -> Durability {
        self.0.durability()
    }
}

/// The log of facts is lost and begun anew, so nothing says that a piece is there, but its file is. It can be removed
/// by its hash, and also by whoever lost the word of the first try.
#[test]
fn a_piece_that_nothing_knows_can_be_removed() {
    let files = Mem::default();
    let open = |files: &Mem, begin_lost_anew| {
        let files = CannotList(files.clone());
        let log = Settings { begin_lost_anew, ..SETTINGS };
        let settings = ceg_store::store::Settings { log, ..Default::default() };
        TheStore::open(Arc::new(files), || Ok(MemoryIndex::new()), TestRule, settings)
    };
    let s = open(&files, false).unwrap().0;
    for i in [1, 2] {
        assert!(s.put_piece(&[i; 32], 712, &mut &[text(i), vec![0; 100]].concat()[..712]).unwrap());
    }
    drop(s);
    let mut image = files.image();
    image.retain(|name, _| !name.starts_with("own-") && name != "index" && name != "closed");
    let files = Mem::from(image);
    assert!(open(&files, false).is_err());
    let (s, opening) = open(&files, true).unwrap();
    // "not known" is not "none"
    assert_eq!(opening.unrecorded, Unrecorded::NotKnown);
    assert!(!s.has_piece(&[1; 32]).unwrap() && is_there(&files.image(), 1));
    assert!(s.remove_piece(&[1; 32]).unwrap(), "it says that something was there");
    assert!(!is_there(&files.image(), 1) && is_there(&files.image(), 2));
    assert!(!s.remove_piece(&[1; 32]).unwrap() && !s.remove_piece(&[3; 32]).unwrap());
    // put again it is a piece like any other
    assert!(s.put_piece(&[2; 32], 3, &mut &b"new"[..]).unwrap());
    assert_eq!(s.read_piece(&[2; 32], 0, 9).unwrap().unwrap(), b"new");
    assert!(!is_there(&files.image(), 2));
    // a writer that was dropped leaves a file too
    let mut w = s.begin_piece(&[4; 32], 800).unwrap();
    w.write(&text(4)).unwrap();
    drop(w);
    assert!(is_there(&files.image(), 4) && s.remove_piece(&[4; 32]).unwrap() && !is_there(&files.image(), 4));
}

/// After the loss of the facts each open says which files of bytes no fact names, until they are removed or put again.
#[test]
fn files_of_bytes_without_a_record_are_told_of() {
    let open = |files: &SimFiles, begin_lost_anew| {
        let log = Settings { begin_lost_anew, ..SETTINGS };
        let settings = ceg_store::store::Settings { log, ..Default::default() };
        TheStore::open(Arc::new(files.clone()), || Ok(MemoryIndex::new()), TestRule, settings).map(|mut s| {
            if let Unrecorded::Files(files) = &mut s.1.unrecorded {
                files.sort_unstable();
            }
            s
        })
    };
    let disk = |files: &SimFiles, change: &dyn Fn(&mut SimDisk)| {
        let mut disk = files.disk();
        change(&mut disk);
        SimFiles::from_disk(disk, false)
    };
    let mut files = SimFiles::new();
    let (s, opening) = open(&files, false).unwrap();
    assert_eq!(opening.unrecorded, Unrecorded::Nothing);
    for (i, len) in [(3, 700), (1, 5), (2, 100_000)] {
        assert!(s.put_piece(&[i; 32], len, &mut &vec![i; len as usize][..]).unwrap());
    }
    let mut w = s.begin_piece(&[4; 32], 1000).unwrap();
    w.write(&[4; 300]).unwrap();
    // the process ends here, and the facts are lost
    let stray = |disk: &mut SimDisk| {
        disk.0.retain(|name, _| !name.starts_with("own-") && !name.starts_with("newest-own"));
        let wrong = format!("bytes/09/{}", "01".repeat(32));
        // names that are none of the store's, and a file that came back after it was removed
        for name in ["bytes/zz/readme", "bytes/readme", "bytes/05/0505", "bytes/06/x", &wrong] {
            disk.0.insert(name.into(), Arc::new(vec![1; 9]));
        }
        disk.0.insert(format!("bytes/07/{}", "07".repeat(32)), Arc::new(vec![]));
    };
    files = disk(&files, &stray);
    drop((s, w));
    let mut left = vec![([1; 32], 5), ([2; 32], 100_000), ([3; 32], 700), ([4; 32], 300)];
    let s = open(&files, true).unwrap();
    assert_eq!(s.1.unrecorded, Unrecorded::Files(left.clone()));
    drop(s);
    // the caller may have died with the news: the next open has it again
    let (s, opening) = open(&files, false).unwrap();
    assert_eq!(opening.unrecorded, Unrecorded::Files(left.clone()));
    assert!(s.remove_piece(&[2; 32]).unwrap());
    assert!(s.put_piece(&[3; 32], 700, &mut &[3; 700][..]).unwrap());
    drop(s);
    left.retain(|f| f.0 != [2; 32] && f.0 != [3; 32]);
    let (s, opening) = open(&files, false).unwrap();
    assert_eq!(opening.unrecorded, Unrecorded::Files(left));
    assert_eq!(s.read_piece(&[3; 32], 0, 9).unwrap().unwrap(), [3; 9]);
    assert!(s.remove_piece(&[1; 32]).unwrap() && s.remove_piece(&[4; 32]).unwrap());
    drop(s);
    assert_eq!(open(&files, false).unwrap().1.unrecorded, Unrecorded::Files(vec![]));
}

/// Zeros that the log did not write are damage: neither of the two tidyings goes past them.
#[test]
fn zeros_that_the_log_did_not_write_are_damage() {
    let (files, m) = full();
    let mut image = files.image();
    image.get_mut("log-00000001").unwrap()[1024..].fill(0);
    let files = Mem::from(image);
    let mut s = open(&files, SETTINGS, m.clone()).unwrap().0;
    assert!(matches!(s.0.tidy(1, m.covers.0), Err(Error::Damaged { at: 1024, .. })));
    // one row of them is erased: that place is written over, and the others are still damage
    s.1.add(&s.0.erase(&[2; 32], &[m.rows[&3].at], &TestRule).unwrap());
    assert!(matches!(s.0.tidy(1, m.covers.0), Err(Error::Damaged { at: 1024, .. })));
    drop(s);
    // an index made from nothing is told, and so is every later one, also after tidyings
    let lost = m.rows.values().filter(|e| e.at.segment == 1).count();
    assert!(lost > 2);
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    for time in 0..3 {
        let len = files.image().iter().filter(|f| f.0.starts_with("log-00000001")).map(|f| f.1.len()).max();
        assert_eq!(s.1.rows.len(), 14 - lost);
        let tidied = s.0.tidy(1, s.1.covers.0).unwrap();
        assert_eq!(tidied.is_some(), time == 0, "it is as small as it can be after the first");
        tidied.iter().for_each(|c| s.1.add(c));
        assert!(time == 0 || len < Some(1200), "{len:?}");
        drop(s);
        let (now, damage) = open(&files, SETTINGS, Model::default()).unwrap();
        assert!(damage.iter().any(|d| d.file.starts_with("log-00000001") && d.at == 1024), "{time}: {damage:?}");
        s = now;
    }
}

/// The same for the facts. Where a value was to go the log wrote over it, and a tidying goes past that.
#[test]
fn a_fact_of_zeros_is_not_tidied_away() {
    let files = Mem::default();
    let (mut log, mut m) = open(&files, SETTINGS, Model::default()).unwrap().0;
    let set = |log: &mut ceg_store::log::Log<Mem>, m: &mut Model, key: u8| {
        let change = Change { space: 1, key: &[key], value: Some(&[key; 900]) };
        let c = log.change(&[change], &|s, k| m.fact(s, k)).unwrap();
        m.add(&c);
    };
    (1..=9).for_each(|key| set(&mut log, &mut m, key));
    let at = m.facts[&(1, vec![2])];
    assert!(at.segment == 1 && m.covers.1.segment > 2);
    drop(log);
    let mut image = files.image();
    image.get_mut("own-00000001").unwrap()[at.offset as usize..][..at.len as usize].fill(0);
    let files = Mem::from(image);
    let mut log = open(&files, SETTINGS, m.clone()).unwrap().0 .0;
    let e = log.tidy_facts(m.covers.1, &|s, k| m.fact(s, k), false).map(drop);
    assert!(matches!(e, Err(Error::Damaged { at: n, .. }) if n == u64::from(at.offset)), "{e:?}");
    set(&mut log, &mut m, 2);
    let c = log.tidy_facts(m.covers.1, &|s, k| m.fact(s, k), false).unwrap().unwrap();
    m.add(&c);
    assert!((1..=9).all(|key| log.fact(m.facts[&(1, vec![key])], 1, &[key]).unwrap() == [key; 900]));
}

/// A row whose head cannot be read is erased, or an open finds it without an index. The power goes at any moment of
/// that: what a cut leaves of the writing is not taken for all of it, and the text is in no file in the end.
#[test]
fn a_cut_while_it_is_written_over() {
    let (files, m) = full();
    let at = m.rows[&2].at;
    let mut image = files.image();
    image.get_mut(&file(at)).unwrap()[at.offset as usize + 60] ^= 1;
    let disk = SimDisk(image.into_iter().map(|(name, f)| (name, Arc::new(f))).collect());
    let mut torn = 0;
    for erased in [true, false] {
        let files = SimFiles::from_disk(disk.clone(), true);
        let index = if erased { m.clone() } else { Model::default() };
        let mut s = open(&files, SETTINGS, index.clone()).unwrap().0;
        if erased {
            s.0.erase(&[1; 32], &[at], &TestRule).unwrap();
        }
        drop(s);
        let record = files.record();
        for after in 0..=record.len() {
            for variant in 0..150 {
                let disk = record.disk(after, variant, &mut SimRng(after as u64 * 100 + variant));
                let f = &disk.0[&file(at)][at.offset as usize..][..at.len as usize];
                torn += usize::from(f.starts_with(&[0xce, 8]) && f[40..].iter().any(|b| *b != 0));
                let files = SimFiles::from_disk(disk, false);
                let mut s = open(&files, SETTINGS, index.clone()).unwrap().0;
                if erased {
                    // confirmed or not, whoever asks once more gets it
                    s.0.erase(&[1; 32], &[at], &TestRule).unwrap();
                }
                let now = files.disk().0.into_iter().map(|(name, f)| (name, f.to_vec())).collect();
                assert!(!is_there(&now, 1), "erased {erased}, after {after}, disk {variant}");
            }
        }
    }
    assert!(torn > 5, "{torn}");
}

/// The end of an erasure's commit is damaged, and the segment it wrote to was tidied after that. The erasure was done
/// before anything came after it, and its places are those of the old file: nobody may write there once more.
#[test]
fn an_old_erasure_is_not_done_again_in_a_tidied_segment() {
    let mut between = 0;
    for first in (400..1100).step_by(8) {
        let files = Mem::default();
        let (mut log, mut m) = open(&files, SETTINGS, Model::default()).unwrap().0;
        for i in 0..14u8 {
            let mut b = text(i);
            b.resize(if i == 0 { first } else { 260 }, 0);
            let put = Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &b };
            m.add(&log.put(&[put], &TestRule).unwrap());
        }
        m.add(&log.erase(&[0; 32], &m.voices(&[0; 32]), &TestRule).unwrap());
        let (at, was) = (m.covers.0, m.rows[&4].at);
        m.add(&log.erase(&[3; 32], &[was], &TestRule).unwrap());
        let end = m.covers.0;
        assert!(was.segment == 1 && at.segment == end.segment);
        let put = Put { statement: [77; 32], row: [77; 32], first_held: 1, bytes: &text(77) };
        while m.covers.0.segment == 1 {
            m.add(&log.put(&[put], &TestRule).unwrap());
        }
        m.add(&log.tidy(1, m.covers.0).unwrap().unwrap());
        let live: Vec<_> = m.rows.values().filter(|e| !m.erased.contains(&e.number)).cloned().collect();
        between += usize::from(live.iter().any(|e| e.at.segment == 1 && e.at.offset == was.offset + was.len));
        drop(log);
        let mut image = files.image();
        let name = if at.segment == 1 { "log-00000001-b".into() } else { format!("log-{:08}", at.segment) };
        let f = image.get_mut(&name).unwrap();
        // the last record before the next commit: 56 bytes
        f[end.offset as usize - 50] ^= 1;
        let ((log, now), damage) = open(&Mem::from(image), SETTINGS, Model::default()).unwrap();
        assert!(!damage.is_empty());
        for e in &live {
            let read = log.statement(now.rows[&e.number].at, &e.statement);
            assert!(read.as_ref().is_ok_and(|s| s.bytes.is_some()), "{first}: number {}: {read:?}", e.number);
        }
    }
    assert!(between > 0, "no old place ends where a record begins now");
}
