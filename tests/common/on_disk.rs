//! **The one search for erased text on the disk.** It goes into every folder, since the CEG store is a folder where
//! SQLite is a file. It says which files it looked into, and it fails where it looked into none: a search in the wrong
//! place finds nothing, and "nothing" is what such a test hopes for.
#![allow(dead_code)]

use std::path::{Path, PathBuf};

/// What a search saw.
pub struct Searched {
    /// The files that were read whole.
    pub files: Vec<PathBuf>,
    /// Each file that holds a mark, with the mark.
    pub hits: Vec<(String, String)>,
}

/// Look for `marks` in every file under `roots`, which are files or folders. Fails if no file was looked into, or if one
/// could not be read (one that is gone meanwhile is left out).
pub fn search(roots: &[PathBuf], marks: &[Vec<u8>]) -> Searched {
    let gone = |e: &std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
    let (mut files, mut hits, mut left) = (vec![], vec![], roots.to_vec());
    while let Some(path) = left.pop() {
        if path.is_dir() {
            for entry in std::fs::read_dir(&path).expect("the folder is read") {
                left.push(entry.expect("the folder is read").path());
            }
            continue;
        }
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if gone(&e) => continue,
            Err(e) => panic!("{} was not searched: {e}", path.display()),
        };
        for m in marks {
            if bytes.windows(m.len()).any(|w| w == m.as_slice()) {
                let mark = String::from_utf8_lossy(m).into_owned();
                hits.push((path.display().to_string(), mark));
            }
        }
        files.push(path);
    }
    assert!(
        !files.is_empty(),
        "the search looked into no file: {roots:?}"
    );
    Searched { files, hits }
}

/// Every (file, mark) under `root`.
pub fn found_on_disk(root: &Path, marks: &[Vec<u8>]) -> Vec<(String, String)> {
    search(&[root.to_path_buf()], marks).hits
}
