//! What the files of this system say where a name is a folder, where a folder is a file, and of the topmost folder of all.
#![cfg(unix)]
use ceg_store::{
    files::{mover, Files, SystemFiles},
    Error,
};
use std::path::{Path, PathBuf};

fn folder(name: &str) -> PathBuf {
    let folder = std::env::temp_dir().join(format!("ceg-refuses-{name}-{}", std::process::id()));
    _ = std::fs::remove_dir_all(&folder);
    folder
}

/// A name that is a folder is not "not there": whoever asks for it as a file gets an error, and the folder stays. So with a file whose names
/// are asked for.
#[test]
fn a_folder_is_no_file_and_a_file_is_no_folder() {
    let root = folder("names");
    let files = SystemFiles::new(&root).unwrap();
    files.open("bytes/ab/cd", true).unwrap().unwrap();
    for create in [false, true] {
        assert!(matches!(files.open("bytes", create), Err(Error::Io(_))));
    }
    assert!(matches!(files.delete("bytes"), Err(Error::Io(_))));
    assert!(matches!(files.names("bytes/ab/cd"), Err(Error::Io(_))));
    assert!(files.open("bytes/ab/cd", false).unwrap().is_some());
    // what is really not there is no error
    assert!(files.open("bytes/ab/ce", false).unwrap().is_none());
    files.delete("bytes/ab/ce").unwrap();
    assert_eq!(files.names("bytes/ce").unwrap(), Some(vec![]));
    std::fs::remove_dir_all(&root).unwrap();
}

/// The topmost folder has none above it. Nothing is made in it here.
#[test]
fn the_topmost_folder_can_be_looked_at() {
    let files = SystemFiles::new(Path::new("/")).unwrap();
    assert!(files.names("").unwrap().is_some());
    assert!(files.open("there-is-no-such-file", false).unwrap().is_none());
}

/// Nobody can say whether a store is there, as the way to it leads through a file: that is an error and not "nothing was there".
#[test]
fn wiping_where_nobody_can_look_is_an_error() {
    let root = folder("wipe");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("file"), b"x").unwrap();
    assert!(matches!(mover::wipe_folder(&root.join("file/store")), Err(Error::Io(_))));
    assert!(mover::wipe_folder(&root.join("none")).unwrap().safe);
    std::fs::remove_dir_all(&root).unwrap();
}
