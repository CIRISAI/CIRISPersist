//! What an open does to the files of a lost log, on real files: on Windows a file goes only when nobody has it open.
#![cfg(all(feature = "redb", any(unix, windows)))]
mod log_common;
use ceg_store::{
    files::SystemFiles,
    index::RedbIndex,
    log::{Change, Harm, Settings, Which},
    store::{Opening, Settings as StoreSettings, Store, Unrecorded},
    types::Put,
    Error, Result,
};
use log_common::{TestRule, SETTINGS};
use std::{
    fs,
    path::{Path, PathBuf},
};

/// A folder of this test, gone when it ends.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("ceg-log-{name}-{}", std::process::id()));
        _ = fs::remove_dir_all(&dir);
        Dir(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        _ = fs::remove_dir_all(&self.0);
    }
}

type Real = Store<SystemFiles, RedbIndex<SystemFiles>, TestRule>;

fn open(dir: &Dir, begin_lost_anew: bool) -> Result<(Real, Opening)> {
    let settings = StoreSettings { log: Settings { begin_lost_anew, ..SETTINGS }, ..Default::default() };
    Store::open_folder(&dir.0, TestRule, settings)
}

fn text(i: u8) -> Vec<u8> {
    [&[0; 11][..], format!("the text of row {i:03}").as_bytes(), &[i; 700]].concat()
}

/// All files, by their path in the folder with `/`.
fn all(folder: &Path, at: &str, out: &mut Vec<(String, Vec<u8>)>) {
    for entry in fs::read_dir(folder).unwrap() {
        let entry = entry.unwrap();
        let name = format!("{at}{}", entry.file_name().to_str().unwrap());
        match entry.file_type().unwrap().is_dir() {
            // Windows lets nobody read it while the store is open
            false if name == "lock" => {}
            true => all(&entry.path(), &format!("{name}/"), out),
            false => out.push((name, fs::read(entry.path()).unwrap())),
        }
    }
}

fn files(dir: &Dir) -> Vec<(String, Vec<u8>)> {
    let mut out = vec![];
    all(&dir.0, "", &mut out);
    out
}

/// In which files the beginning of this text is.
fn has(dir: &Dir, i: u8) -> Vec<String> {
    let tag = format!("the text of row {i:03}");
    let found = files(dir).into_iter().filter(|(_, f)| f.windows(tag.len()).any(|w| w == tag.as_bytes()));
    found.map(|(name, _)| name).collect()
}

/// Rows 0 to 13 in three segments, facts in some, and three pieces, whose texts are 101 to 103.
fn full(dir: &Dir) {
    let (s, opening) = open(dir, false).unwrap();
    assert_eq!(opening, Opening::default());
    for i in 0..14 {
        s.put(&[Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &text(i) }]).unwrap();
        s.change(&[Change { space: 1, key: &[i], value: Some(&text(50 + i)) }]).unwrap();
    }
    for i in 101..=103 {
        assert!(s.put_piece(&[i; 32], text(i).len() as u64, &mut &text(i)[..]).unwrap());
    }
    s.close().unwrap();
    assert!((0..14).all(|i| has(dir, i).len() == 1 && has(dir, 50 + i).len() == 1));
}

/// Both logs are lost, for every header is and so is `confirmed`, and begun anew: every open names their files, which are as they were, and no text of theirs is
/// anywhere else. Each log's are removed by a word of its own.
#[test]
fn a_log_begun_anew_sets_the_old_one_aside() {
    let dir = Dir::new("anew");
    full(&dir);
    let old: Vec<_> =
        files(&dir).into_iter().map(|f| f.0).filter(|n| n.starts_with("log-0") || n.starts_with("own-0")).collect();
    assert!(old.iter().filter(|n| n.starts_with("log")).count() > 2, "{old:?}");
    assert!(old.iter().filter(|n| n.starts_with("own")).count() > 2, "{old:?}");
    for name in &old {
        let mut b = fs::read(dir.0.join(name)).unwrap();
        b[..1024].fill(0);
        fs::write(dir.0.join(name), b).unwrap();
    }
    // that says the number in the headers too, and then the logs could be read
    fs::remove_file(dir.0.join("confirmed")).unwrap();
    fs::remove_file(dir.0.join("index")).unwrap();
    assert!(matches!(open(&dir, false).map(drop), Err(Error::Lost { log: Which::Statements })));
    assert_eq!(has(&dir, 3).len(), 1, "a refusal removes nothing");
    let mut before: Vec<_> = files(&dir).into_iter().filter(|f| old.contains(&f.0)).collect();
    before.sort_unstable();
    for time in 0..3 {
        let (s, opening) = open(&dir, time == 0).unwrap();
        let anew = opening.damage.iter().filter(|d| d.kind == Harm::BegunAnew).count();
        assert!(opening.facts_lost && anew == 2 && (time == 0 || opening.damage.len() == 2), "{:?}", opening.damage);
        assert_eq!(s.row(&[3; 32]).unwrap().len(), 0);
        let mut named: Vec<_> = opening.aside.iter().map(|a| (a.file.clone(), a.bytes)).collect();
        named.sort_unstable();
        assert_eq!(named, before.iter().map(|f| (f.0.clone(), f.1.len() as u64)).collect::<Vec<_>>());
        assert!(before.iter().all(|f| files(&dir).contains(f)), "open {time}: as they were");
        for i in 0..14 {
            assert_eq!((has(&dir, i).len(), has(&dir, 50 + i).len()), (1, 1), "open {time}, row {i}");
        }
        s.close().unwrap();
    }
    let (s, _) = open(&dir, false).unwrap();
    s.remove_aside(Which::Statements).unwrap();
    assert!((0..14).all(|i| has(&dir, i).is_empty() && has(&dir, 50 + i).len() == 1));
    s.close().unwrap();
    let (s, opening) = open(&dir, false).unwrap();
    assert!(opening.aside.iter().all(|a| a.log == Which::Facts) && !opening.aside.is_empty());
    s.remove_aside(Which::Facts).unwrap();
    assert!((0..14).all(|i| has(&dir, 50 + i).is_empty()));
    s.close().unwrap();
    assert_eq!(open(&dir, false).unwrap().1.aside, []);
}

/// The facts are lost, so nothing names the files of the pieces: each open tells of them until they are removed. One is
/// removed while another program has it open. Where its name stays until that program closes it, the store opens
/// all the same.
#[test]
fn files_of_bytes_without_a_record_are_named() {
    let dir = Dir::new("bytes");
    full(&dir);
    for (name, _) in files(&dir) {
        if name.starts_with("own-") || name == "newest-own" || name == "index" {
            fs::remove_file(dir.0.join(name)).unwrap();
        }
    }
    let told = |opening: Opening| match opening.unrecorded {
        Unrecorded::Files(mut files) => {
            files.sort_unstable();
            files
        }
        other => panic!("{other:?}"),
    };
    let len = text(101).len() as u64;
    let (s, opening) = open(&dir, true).unwrap();
    assert_eq!(told(opening), [([101; 32], len), ([102; 32], len), ([103; 32], len)]);
    assert!(!s.has_piece(&[101; 32]).unwrap() && s.remove_piece(&[101; 32]).unwrap());
    assert_eq!(has(&dir, 101), [""; 0]);
    s.close().unwrap();
    let (s, opening) = open(&dir, false).unwrap();
    assert_eq!(told(opening), [([102; 32], len), ([103; 32], len)]);
    let held = fs::File::open(dir.0.join(format!("bytes/66/{}", "66".repeat(32)))).unwrap();
    assert!(s.remove_piece(&[102; 32]).unwrap());
    assert_eq!(held.metadata().unwrap().len(), 0, "whoever has it open has nothing");
    s.close().unwrap();
    let (s, opening) = open(&dir, false).unwrap();
    println!("while a removed file is open elsewhere: {:?}", opening.unrecorded);
    assert!(opening.unrecorded == Unrecorded::NotKnown || told(opening) == [([103; 32], len)]);
    s.close().unwrap();
    drop(held);
    assert_eq!(told(open(&dir, false).unwrap().1), [([103; 32], len)]);
}
