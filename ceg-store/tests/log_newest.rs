//! The notes `newest-log` and `newest-own`: how far each log goes, whatever is lost of it.
mod log_common;
use ceg_store::{
    files::{Durability, File, Files},
    log::Change,
    types::Put,
    Error, Result,
};
use log_common::*;
use std::sync::{
    atomic::{AtomicU32, Ordering::Relaxed},
    Arc,
};

/// A store with some segments of each log.
fn full() -> (Mem, Model) {
    let files = Mem::default();
    let (mut log, mut m) = open(&files, SETTINGS, Model::default()).unwrap().0;
    for i in 0..30u8 {
        let bytes = [vec![0; 11], vec![i; 700]].concat();
        let put = Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &bytes };
        m.add(&log.put(&[put], &TestRule).unwrap());
        let c = [Change { space: 1, key: &[i], value: Some(&[i; 500]) }];
        m.add(&log.change(&c, &|s, k| m.fact(s, k)).unwrap());
    }
    assert!(m.covers.0.segment > 3 && m.covers.1.segment > 3);
    (files, m)
}

/// The note is lost or damaged: that is told, all is found, and it is written again.
#[test]
fn a_lost_note_is_told_of_and_written_again() {
    let (files, m) = full();
    let whole = files.image();
    for name in ["newest-log", "newest-own"] {
        for kind in ["gone", "empty", "cut", "both", "one", "the other"] {
            for index in [m.clone(), Model::default()] {
                let what = format!("{name} {kind}, index {:?}", index.covers);
                let mut image = whole.clone();
                let f = image.get_mut(name).unwrap();
                match kind {
                    "empty" => f.clear(),
                    "cut" => f.truncate(10),
                    "both" => [13, 525].iter().for_each(|i| f[*i] ^= 1),
                    "one" => f[13] ^= 1,
                    "the other" => f[525] ^= 1,
                    _ => _ = image.remove(name),
                }
                let files = Mem::from(image);
                let (s, damage) = open(&files, SETTINGS, index).unwrap();
                assert_eq!(s.1.rows.len() + s.1.facts.len(), 60, "{what}");
                assert_eq!(
                    damage.iter().map(|d| &d.file[..]).collect::<Vec<_>>(),
                    match kind {
                        "one" | "the other" => vec![],
                        _ => vec![name],
                    },
                    "{what}"
                );
                drop(s);
                assert_eq!(files.image()[name], whole[name], "{what}: not written again");
                assert_eq!(open(&files, SETTINGS, Model::default()).unwrap().1, [], "{what}");
            }
        }
    }
}

/// These files are full once, at one write to a note.
#[derive(Clone)]
struct FullAt(Mem, Arc<AtomicU32>);
struct FullFile(<Mem as Files>::File, Option<Arc<AtomicU32>>);

impl Files for FullAt {
    type File = FullFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<FullFile>> {
        let count = name.starts_with("newest").then(|| self.1.clone());
        Ok(self.0.open(name, create)?.map(|f| FullFile(f, count)))
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.0.delete(name)
    }
    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        self.0.names(folder)
    }
    fn free_space(&self) -> Result<Option<u64>> {
        Ok(None)
    }
    fn durability(&self) -> Durability {
        Durability::Synced
    }
}
impl File for FullFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        self.0.read_at(buf, at)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        // 0: never
        if self.1.as_ref().is_some_and(|n| n.load(Relaxed) > 0 && n.fetch_sub(1, Relaxed) == 1) {
            return Err(Error::Full);
        }
        self.0.write_at(buf, at)
    }
    fn sync(&self) -> Result<()> {
        self.0.sync()
    }
    fn truncate(&self, len: u64) -> Result<()> {
        self.0.truncate(len)
    }
    fn size(&self) -> Result<u64> {
        self.0.size()
    }
}

/// Some systems need room also to write over what is there. A segment that was taken back for that is not missed.
#[test]
fn no_room_for_the_note() {
    for at in 1..=2 {
        let (files, m) = full();
        let files = FullAt(files, Arc::new(AtomicU32::new(0)));
        let (mut log, mut m) = open(&files, SETTINGS, m).unwrap().0;
        let segment = m.covers.0.segment;
        files.1.store(at, Relaxed);
        let bytes = [0; 2000];
        let e = (40..60u8).find_map(|i| {
            let put = Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &bytes };
            log.put(&[put], &TestRule).map(|c| m.add(&c)).err()
        });
        assert!(matches!(e, Some(Error::Full)), "{e:?}");
        assert_eq!(m.covers.0.segment, segment, "it was a new segment that did not fit");
        drop(log);
        let ((_, again), damage) = open(&files, SETTINGS, Model::default()).unwrap();
        assert_eq!((again.rows.len(), damage), (m.rows.len(), vec![]), "write {at}");
    }
}

/// A tidying was cut short, its note is lost, and so are many segments before it: its second file is found all the
/// same, and only one of the two is left.
#[test]
fn a_segment_with_two_files_behind_a_gap() {
    let files = Mem::default();
    let (mut log, mut m) = open(&files, SETTINGS, Model::default()).unwrap().0;
    for i in 0..40u8 {
        let put = Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &[0; 2500] };
        m.add(&log.put(&[put], &TestRule).unwrap());
    }
    let n = m.covers.0.segment - 2;
    assert!(n > 12);
    let row = m.rows.values().find(|e| e.at.segment == n).unwrap().row;
    m.add(&log.erase(&row, &m.voices(&row), &TestRule).unwrap());
    let mut tidying = log.begin_tidy(n, m.covers.0).unwrap();
    while tidying.step().unwrap() {}
    drop((tidying, log));
    let mut image = files.image();
    let two =
        |i: &Image| [format!("log-{n:08}"), format!("log-{n:08}-b")].iter().filter(|f| i.contains_key(*f)).count();
    assert_eq!(two(&image), 2);
    (2..n).for_each(|n| _ = image.remove(&format!("log-{n:08}")).unwrap());
    image.remove("tidying").unwrap();
    let files = Mem::from(image);
    let (_, damage) = open(&files, SETTINGS, Model::default()).unwrap();
    assert!(damage.iter().any(|d| d.file == "tidying"), "{damage:?}");
    assert_eq!(two(&files.image()), 1);
}
