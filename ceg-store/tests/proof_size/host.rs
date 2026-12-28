//! Without the store, but with what of the standard library any program that keeps something uses already, as
//! Persist does: files, folders, maps, threads' locks, numbers and errors in words.
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    io::{Read, Seek, SeekFrom, Write},
    sync::{Arc, Mutex, RwLock},
};

fn all(folder: &str) -> std::io::Result<usize> {
    let path = std::path::absolute(folder)?.join("a");
    fs::create_dir_all(folder)?;
    let mut f = fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&path)?;
    f.write_all(b"abc")?;
    f.sync_all()?;
    f.set_len(2)?;
    f.seek(SeekFrom::Start(0))?;
    let mut s = String::new();
    f.read_to_string(&mut s)?;
    let words: HashMap<String, usize> = s.split(' ').map(|w| (w.to_owned(), w.len())).collect();
    let sorted: Arc<RwLock<BTreeMap<Vec<u8>, usize>>> = Arc::default();
    let seen: Mutex<HashSet<usize>> = Mutex::default();
    for (w, n) in words {
        sorted.write().map_err(|_| std::io::Error::other("poisoned"))?.insert(w.into_bytes(), n);
        seen.lock().map_err(|_| std::io::Error::other("poisoned"))?.insert(n);
    }
    fs::remove_file(path)?;
    println!("{sorted:?} {seen:?} {:08x} {:.3}", s.len(), s.len() as f64);
    Ok(s.len())
}

fn main() {
    match all(&std::env::args().nth(1).unwrap_or_default()) {
        Ok(n) => println!("{n}"),
        Err(e) => println!("{e}"),
    }
}
