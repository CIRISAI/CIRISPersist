//! Running the tool on a folder, and reading back what it exports.
#![allow(dead_code)]
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU32, Ordering},
    time::{Duration, SystemTime},
};

/// Damage the first record in each of these files of a log. A store that opens this writes over what it cannot read, by a
/// record of kind 8.
pub fn damage_first_records<'a>(files: impl Iterator<Item = (&'a String, &'a mut Vec<u8>)>, one_in: usize) {
    let logs = files.filter(|(name, b)| (name.starts_with("log-0") || name.starts_with("own-0")) && b.len() > 1100);
    logs.step_by(one_in).for_each(|(_, b)| b[1024 + 9] ^= 1);
}

/// How many files of the log with this beginning of the name have a record of kind 8.
pub fn written_over<'a>(files: impl Iterator<Item = (&'a String, &'a Vec<u8>)>, log: &str) -> usize {
    let is_one = |b: &[u8]| b[..2] == [0xCE, 8] && b[24..40] == [0; 16];
    files
        .filter(|(n, b)| {
            n.starts_with(log)
                && b.len() > 1024
                && b[1024..]
                    .chunks(8)
                    .enumerate()
                    .any(|(i, _)| b.get(1024 + i * 8..1024 + i * 8 + 40).is_some_and(is_one))
        })
        .count()
}

/// A folder that goes when the test passes.
pub struct Folder(pub PathBuf);

impl Folder {
    pub fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ceg-tool-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Folder(dir)
    }

    /// A folder with these files.
    pub fn of<'a>(files: impl IntoIterator<Item = (&'a String, &'a Vec<u8>)>) -> Self {
        let folder = Self::new();
        for (name, bytes) in files {
            folder.write(name, bytes);
        }
        folder
    }

    pub fn write(&self, name: &str, bytes: &[u8]) {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, bytes).unwrap();
        // Long ago, so that whoever writes it again gives it another time, also with the same bytes and in the same tick of
        // the clock, which can be 16 ms on Windows
        let long_ago = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        fs::File::options().write(true).open(&path).unwrap().set_modified(long_ago).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), long_ago);
    }

    pub fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.0.join(name)).unwrap()
    }

    pub fn files(&self) -> BTreeMap<String, Vec<u8>> {
        let all = self.all().into_iter();
        all.filter_map(|(name, (b, _))| Some((name.to_str().unwrap().replace('\\', "/"), b?))).collect()
    }

    /// Every file and folder in it: its bytes, and when it was changed.
    fn all(&self) -> BTreeMap<PathBuf, (Option<Vec<u8>>, SystemTime)> {
        fn walk(root: &Path, at: &Path, all: &mut BTreeMap<PathBuf, (Option<Vec<u8>>, SystemTime)>) {
            for e in fs::read_dir(at).unwrap() {
                let path = e.unwrap().path();
                // An open store holds its lock, and Windows lets nobody read a file that is locked, not even
                // the same process through another handle. The file `lock` never has a byte in it.
                let bytes = path.is_file().then(|| match fs::read(&path) {
                    Ok(bytes) => bytes,
                    Err(_) if path.file_name().is_some_and(|n| n == "lock") => Vec::new(),
                    Err(e) => panic!("{}: {e}", path.display()),
                });
                let changed = fs::metadata(&path).unwrap().modified().unwrap();
                if bytes.is_none() {
                    walk(root, &path, all);
                }
                all.insert(path.strip_prefix(root).unwrap().to_owned(), (bytes, changed));
            }
        }
        let mut all = BTreeMap::new();
        walk(&self.0, &self.0, &mut all);
        all
    }

    /// Run the tool, and see that nothing in the folder is another: no byte, no name, no time.
    pub fn run(&self, command: &str, words: &[&str]) -> Said {
        let before = self.all();
        let said = self.run_only(command, words);
        assert!(self.all() == before, "{command} {words:?} changed the store");
        said
    }

    pub fn run_only(&self, command: &str, words: &[&str]) -> Said {
        said(self.command(command, words).output().unwrap())
    }

    pub fn command(&self, command: &str, words: &[&str]) -> Command {
        let mut c = tool();
        c.arg(command).arg(&self.0).args(words).stdout(Stdio::piped());
        c
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

pub fn tool() -> Command {
    Command::new(env!("CARGO_BIN_EXE_ceg-store"))
}

#[derive(Debug)]
pub struct Said {
    pub code: i32,
    pub out: String,
    pub err: String,
}

pub fn said(o: Output) -> Said {
    let text = |b| String::from_utf8(b).unwrap();
    let said = Said { code: o.status.code().expect("it was killed"), out: text(o.stdout), err: text(o.stderr) };
    // as Rust says it; that the engine of an index did, where nothing of it came out, the tool may tell
    assert!(!said.err.contains("panicked at"), "{said:?}");
    assert!([0, 1, 2].contains(&said.code), "{said:?}");
    said
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    Held(Vec<u8>),
    Erased,
    Damaged,
}

/// One statement of an export.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub number: u64,
    pub row: Vec<u8>,
    pub statement: Vec<u8>,
    pub first_held: u64,
    pub state: State,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Export {
    pub from: u64,
    pub to: Option<u64>,
    pub lines: Vec<Line>,
    pub unreadable: u64,
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let digits: Option<Vec<u8>> = s.chars().map(|c| c.to_digit(16).map(|d| d as u8)).collect();
    Some(digits?.chunks(2).map(|d| d[0] << 4 | d[1]).collect())
}

/// The fields of one line: a flat object of numbers, words without an escape, true and null.
fn fields(line: &str) -> Option<BTreeMap<&str, &str>> {
    let inner = line.strip_prefix('{')?.strip_suffix('}')?;
    inner.split(',').map(|f| f.split_once(':').and_then(|(k, v)| Some((quoted(k)?, v)))).collect()
}

fn quoted(s: &str) -> Option<&str> {
    s.strip_prefix('"')?.strip_suffix('"')
}

/// Read an export back. `None`: it is not a whole one.
pub fn read_export(text: &str) -> Option<Export> {
    let mut lines: Vec<_> = text.lines().map(fields).collect::<Option<_>>()?;
    let end = lines.pop()?;
    let number = |f: &BTreeMap<&str, &str>, name| f.get(name)?.parse::<u64>().ok();
    if *end.get("end")? != "true" || lines.is_empty() {
        return None;
    }
    let head = lines.remove(0);
    if (quoted(head.get("format")?)?, *head.get("version")?) != ("ceg-store export", "1") {
        return None;
    }
    let to = if *head.get("to")? == "null" { None } else { Some(number(&head, "to")?) };
    let (mut all, mut counts) = (vec![], [0, 0, 0]);
    for f in &lines {
        let word = |name| quoted(f.get(name)?);
        let (state, i) = match word("state")? {
            "held" => (State::Held(unhex(word("bytes")?)?), 0),
            "erased" => (State::Erased, 1),
            "damaged" => (State::Damaged, 2),
            _ => return None,
        };
        if i > 0 && f.contains_key("bytes") {
            return None;
        }
        counts[i] += 1;
        let (row, statement) = (unhex(word("row")?)?, unhex(word("statement")?)?);
        all.push(Line { number: number(f, "number")?, row, statement, first_held: number(f, "first_held")?, state });
    }
    let told = [number(&end, "held")?, number(&end, "erased")?, number(&end, "damaged")?];
    let unreadable = number(&end, "unreadable_places")?;
    (told == counts).then_some(Export { from: number(&head, "from")?, to, lines: all, unreadable })
}
