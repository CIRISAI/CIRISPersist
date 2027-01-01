//! Every command of the tool, on stores made here with the store itself.
#![cfg(all(feature = "redb", feature = "check", any(unix, windows)))]
mod store_common;
mod tool_common;
use ceg_store::{
    files::SystemFiles,
    index::{Commit, Fact, Index, RedbIndex},
    log::{self, Change, Log},
    store::{Broke, Opening, Settings, Store, Unrecorded},
    types::{At, Id, Position, Put, Reading, Rule, Space},
    Error,
};
use std::{io::Read, path::Path, process::Stdio};
use store_common::{id, key, statement, ByBytes};
use tool_common::*;

/// As `ByBytes`, and each key has its rows in order of their id too, but for key 5.
struct Rules;

impl Rule for Rules {
    fn version(&self) -> u64 {
        1
    }
    fn read(&self, statement: &[u8]) -> Reading {
        let reading = ByBytes(1).read(statement);
        let by_row = reading.keys.iter().filter(|k| **k != key(5)).copied().collect();
        Reading { by_row, ..reading }
    }
}

type Real = Store<SystemFiles, RedbIndex<SystemFiles>, Rules>;

// the settings have one field more with the feature "mistakes"
#[allow(clippy::field_reassign_with_default)]
fn open_saying(folder: &Folder, begin_lost_anew: bool) -> (Real, Opening) {
    open_salted(folder, begin_lost_anew, 7)
}

#[allow(clippy::field_reassign_with_default)]
fn open_salted(folder: &Folder, begin_lost_anew: bool, salt: u64) -> (Real, Opening) {
    let mut settings = Settings::default();
    settings.log = log::Settings { statements: 2100, facts: 1400, salt: Some(salt), begin_lost_anew };
    Store::open_folder(&folder.0, Rules, settings).unwrap()
}

fn open(folder: &Folder) -> Real {
    open_saying(folder, false).0
}

fn put(store: &Real, statement: u64, row: u64, bytes: &[u8]) {
    let first_held = 1_700_000_000_000 + statement;
    store.put(&[Put { statement: id(statement), row: id(row), first_held, bytes }]).unwrap();
}

fn fact(store: &Real, space: Space, key: &[u8], value: Option<&[u8]>) {
    store.change(&[Change { space, key, value }]).unwrap();
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

const SECRET: &[u8] = b"a private key";

/// Five statements of four rows, one of them erased and its segment tidied; facts of which some are gone; a piece.
fn fill(store: &Real) {
    put(store, 101, 1, &statement(&[2], &[4], 1, 0, b"the first voice"));
    put(store, 102, 1, &statement(&[], &[4], 0, 0, &[b'v'; 300]));
    put(store, 103, 2, &statement(&[1, 3], &[], 0, 0, "a line\nand \u{e9}\u{1b}[2J".as_bytes()));
    fact(store, 3, b"a", Some(b"an old private key"));
    fact(store, 3, b"a", Some(SECRET));
    fact(store, 3, b"gone", Some(b"deleted soon"));
    fact(store, 3, b"gone", None);
    fact(store, 4, &[0, 1], Some(&[5; 300]));
    store.put_piece(&id(200), 100_000, &mut &[7; 100_000][..]).unwrap();
    put(store, 104, 3, &[0xFF; 300]);
    store.set_proof(3, 8, b"the text of some rules").unwrap();
    store.set_proof(4, 7, b"older").unwrap();
    store.erase(&id(1)).unwrap();
    put(store, 105, 4, &statement(&[2], &[5], 0, 0, &[b'x'; 500]));
    assert!(store.tidy(1).unwrap());
}

/// Close a store and give a copy of its folder. A process that another test begins at this moment shares the
/// lock of the store that was closed until it has become the tool, and nobody has the copy's.
fn close(folder: &Folder, store: Real) -> Folder {
    store.close().unwrap();
    Folder::of(&folder.files())
}

fn closed() -> Folder {
    let folder = Folder::new();
    let store = open(&folder);
    fill(&store);
    close(&folder, store)
}

/// Compare with the words in `tests/tool_expected`. With `TOOL_EXPECTED=write` they are written: read them then.
fn expect(name: &str, said: &Said) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/tool_expected").join(name);
    let now = format!("{}{}exit {}\n", said.out, said.err, said.code);
    if std::env::var("TOOL_EXPECTED").is_ok_and(|v| v == "write") {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &now).unwrap();
    }
    let expected = std::fs::read_to_string(&path).unwrap().replace("\r\n", "\n");
    assert!(now == expected, "{name}: expected\n{expected}\nand it is\n{now}");
}

#[test]
fn every_command_on_a_sound_store() {
    let folder = closed();
    let (one, two) = (hex(&id(101)), hex(&id(2)));
    for (name, command, words) in [
        ("list", "list", &[][..]),
        ("list-range", "list", &["--from", "2", "--to", "5", "--limit", "2"]),
        ("list-by-id", "list", &["--by-id", "--limit", "3"]),
        ("list-facts", "list", &["--facts", "3"]),
        ("list-pieces", "list", &["--pieces"]),
        ("show-number", "show", &["3"]),
        ("show-erased", "show", &[&one]),
        ("show-row", "show", &[&two]),
        ("show-binary", "show", &["4"]),
        ("show-not-held", "show", &["99"]),
        ("show-unknown", "show", &[&hex(&id(77))]),
        ("show-key", "show", &["--key", &hex(&key(4))]),
        ("show-fact", "show", &["--fact", "3", "text:a"]),
        ("show-fact-bytes", "show", &["--fact", "3", "61", "--print-the-secret-value"]),
        ("show-no-fact", "show", &["--fact", "3", "text:gone"]),
        ("show-piece", "show", &["--piece", &hex(&id(200))]),
        ("check", "check", &[]),
        ("export", "export", &[]),
        ("export-range", "export", &["--from", "2", "--to", "3"]),
    ] {
        expect(name, &folder.run(command, words));
    }
}

/// The two lists of a key: by arrival, with the erased ones, and by row id without them. The ids are not in order of
/// arrival here.
#[test]
fn the_orders_of_a_list() {
    let folder = Folder::new();
    let store = open(&folder);
    for (n, row) in [(109, 7), (101, 9), (105, 3), (103, 8)] {
        put(&store, n, row, &statement(&[], &[4, 5], 0, 0, b"a text"));
    }
    store.erase(&id(9)).unwrap();
    let folder = close(&folder, store);
    let ids = |out: &str, word: &str| -> Vec<String> {
        out.lines().filter_map(|l| l.split_once(word)).map(|(_, id)| id[..64].to_owned()).collect()
    };
    let show = folder.run("show", &["--key", &hex(&key(4))]).out;
    let (arrival, by_row) = show.split_once("rows under the key in order of their id").unwrap();
    assert_eq!(ids(arrival, "  row "), [8, 3, 9, 7].map(|n| hex(&id(n))));
    assert_eq!(ids(by_row, "    row "), [3, 7, 8].map(|n| hex(&id(n))));
    let show = folder.run("show", &["--key", &hex(&key(5))]).out;
    assert!(
        show.matches("statement ").count() == 4 && show.ends_with("without the erased ones\n    nobody\n"),
        "{show}"
    );

    // from the log: the same without an index
    let mut files = folder.files();
    files.remove("index");
    for folder in [folder, Folder::of(&files)] {
        let list = folder.run("list", &["--by-id"]).out;
        let places = [101, 103, 105, 109].map(|n| list.find(&hex(&id(n))).unwrap());
        assert!(places.is_sorted(), "{list}");
        let list = folder.run("list", &["--by-id", "--limit", "1", "--from", "2"]).out;
        assert!(list.contains(&hex(&id(101))) && list.ends_with("1 shown, 2 more: a larger --limit\n"), "{list}");
    }
}

/// The export is read back, and is what was put.
#[test]
fn an_export_is_the_statements() {
    let folder = closed();
    let export = read_export(&folder.run("export", &[]).out).unwrap();
    let states: Vec<_> = export.lines.iter().map(|l| (l.number, l.state.clone())).collect();
    let expected = [
        State::Erased,
        State::Erased,
        State::Held(statement(&[1, 3], &[], 0, 0, "a line\nand \u{e9}\u{1b}[2J".as_bytes())),
        State::Held(vec![0xFF; 300]),
        State::Held(statement(&[2], &[5], 0, 0, &[b'x'; 500])),
    ];
    assert_eq!(states, (1..).zip(expected).collect::<Vec<_>>());
    let third = &export.lines[2];
    assert_eq!((&third.row, &third.statement), (&id(2).to_vec(), &id(103).to_vec()));
    assert_eq!((third.first_held, export.unreadable), (1_700_000_000_103, 0));

    let part = read_export(&folder.run("export", &["--from", "4", "--to", "4"]).out).unwrap();
    assert_eq!((part.from, part.to), (4, Some(4)));
    assert_eq!(part.lines, export.lines[3..4]);
    // a part of an export is not taken for the whole
    let text = folder.run("export", &[]).out;
    let whole: Vec<_> = text.lines().collect();
    assert!(whole.len() > 5);
    assert!((0..whole.len()).all(|n| read_export(&whole[..n].join("\n")).is_none()));
    let without: Vec<_> = whole.iter().enumerate().filter(|(i, _)| *i != 2).map(|(_, l)| *l).collect();
    assert!(read_export(&without.join("\n")).is_none());
}

/// A secret is printed when it is asked for by name, and else by no command.
#[test]
fn a_secret_is_not_printed() {
    let folder = closed();
    let asked = folder.run("show", &["--fact", "3", "text:a", "--print-the-secret-value"]);
    let secret = [String::from_utf8(SECRET.to_vec()).unwrap(), hex(SECRET)];
    assert!(secret.iter().all(|s| asked.out.contains(s)), "{asked:?}");
    for (command, words) in [
        ("list", &[][..]),
        ("list", &["--facts", "3"]),
        ("show", &["--fact", "3", "text:a"]),
        ("check", &[]),
        ("export", &[]),
    ] {
        let said = folder.run(command, words);
        assert!(!secret.iter().any(|s| said.out.contains(s) || said.err.contains(s)), "{command} {words:?}");
    }
}

/// While a store is open the tool reads nothing; while the tool looks no store opens, and another tool does.
#[test]
fn the_lock() {
    let folder = Folder::new();
    let store = open(&folder);
    fill(&store);
    for command in ["list", "check", "export"] {
        let said = folder.run_only(command, &[]);
        assert_eq!((said.code, &said.out[..]), (2, ""), "{command}: {said:?}");
        assert!(said.err.contains("another process holds this store"), "{said:?}");
    }
    assert_eq!(folder.run_only("show", &["1"]).code, 2);
    // more than a pipe holds, so that the export waits for its reader in the middle
    put(&store, 106, 6, &vec![b'y'; 1 << 20]);
    let folder = close(&folder, store);

    let mut export = folder.command("export", &[]).stderr(Stdio::null()).spawn().unwrap();
    let mut out = export.stdout.take().unwrap();
    let mut begin = [0; 10];
    out.read_exact(&mut begin).unwrap();
    let opened = Store::open_folder(&folder.0, Rules, Settings::default());
    assert!(matches!(opened, Err(Error::Locked)));
    assert_eq!(folder.run_only("check", &[]).code, 0);
    let mut rest = String::new();
    out.read_to_string(&mut rest).unwrap();
    assert_eq!(export.wait().unwrap().code(), Some(0));
    assert_eq!(read_export(&(String::from_utf8_lossy(&begin).to_string() + &rest)).unwrap().lines.len(), 6);
    open(&folder).close().unwrap();
}

/// A store without its lock file: a copy. The tool makes none, and says it.
#[test]
fn no_lock_file() {
    let mut files = closed().files();
    files.remove("lock");
    let folder = Folder::of(&files);
    let said = folder.run("check", &[]);
    assert!(said.code == 0 && said.out.contains("there is no lock file"), "{said:?}");
}

/// The files of a store whose process was killed: what is on the disk while it is open.
fn killed(work: impl FnOnce(&Real)) -> Folder {
    let folder = Folder::new();
    let store = open(&folder);
    fill(&store);
    store.flush().unwrap();
    work(&store);
    let copy = Folder::of(&folder.files());
    drop(store);
    copy
}

#[test]
fn a_store_that_was_not_closed() {
    let folder = killed(|store| {
        put(store, 107, 7, &statement(&[2], &[4], 0, 0, b"after the flush"));
        fact(store, 3, b"a", Some(b"another secret"));
    });
    let check = folder.run("check", &[]);
    assert!(check.code == 0 && check.out.contains("the store was not closed"), "{check:?}");
    assert!(!check.out.contains("needs recovery"), "{check:?}");
    assert_eq!(read_export(&folder.run("export", &[]).out).unwrap().lines.len(), 6);
    // the statement is there, and the index has not heard of it
    let show = folder.run("show", &["6"]);
    assert!(show.code == 0 && show.out.contains("after the flush"), "{show:?}");
    assert_eq!(folder.run("show", &["--fact", "3", "text:a"]).code, 0);
}

/// Half a commit at the end of both logs: it was never confirmed, and the tool leaves it there.
#[test]
fn an_unfinished_end() {
    let mut files = closed().files();
    let next = killed(|s| put(s, 108, 8, &statement(&[], &[], 0, 0, b"half of this"))).files();
    let log = "log-00000004";
    let (now, longer) = (files[log].len(), &next[log]);
    assert_eq!(files[log], longer[..now]);
    let half = longer[..now + 150].to_vec();
    files.insert(log.into(), half);
    let folder = Folder::of(&files);
    for command in ["list", "check"] {
        let said = folder.run(command, &[]);
        assert_eq!(said.code, 0, "{said:?}");
        assert!(said.out.contains("needs recovery and is shown as it lies"), "{said:?}");
        assert!(said.out.contains(&format!("cut 150 bytes off {log} at {now}")), "{said:?}");
    }
    let export = folder.run("export", &[]);
    assert_eq!(read_export(&export.out).unwrap().lines.len(), 5);
    assert!(export.code == 0 && export.err.contains("needs recovery"), "{export:?}");
}

/// The power went after the record of an erasure and before the text was overwritten.
#[test]
fn an_unfinished_erasure() {
    const TEXT: &str = "this text was to go";
    let bytes = statement(&[1], &[4], 0, 0, TEXT.as_bytes());
    let before = killed(|s| put(s, 109, 9, &bytes)).files();
    let mut files = killed(|s| {
        put(s, 109, 9, &bytes);
        s.erase(&id(9)).unwrap();
    })
    .files();
    let log = "log-00000004";
    let after = files.get_mut(log).unwrap();
    after[..before[log].len()].copy_from_slice(&before[log]);
    let folder = Folder::of(&files);

    let list = folder.run("list", &[]);
    assert!(list.out.contains("its text is still in the file"), "{list:?}");
    assert!(list.out.contains(&format!("write in {log}")), "{list:?}");
    let show = folder.run("show", &["6"]);
    assert!(show.out.contains("the erasure was not finished"), "{show:?}");
    let export = folder.run("export", &[]);
    assert_eq!(read_export(&export.out).unwrap().lines[5].state, State::Erased);
    let check = folder.run("check", &[]);
    assert_eq!(check.code, 0, "{check:?}");
    for said in [list, show, export, check] {
        let all = said.out + &said.err;
        assert!(!all.contains(TEXT) && !all.contains(&hex(TEXT.as_bytes())), "{all}");
    }
    assert!(folder.read(log).windows(TEXT.len()).any(|w| w == TEXT.as_bytes()), "it is still there");
}

/// Where these bytes are in a file.
fn find(b: &[u8], what: &[u8]) -> usize {
    b.windows(what.len()).position(|w| w == what).unwrap()
}

/// Damage a store that was closed, and look at it.
fn damaged(name: &str, at: impl FnOnce(&[u8]) -> usize) -> Folder {
    let mut files = closed().files();
    let b = files.get_mut(name).unwrap();
    let at = at(b);
    b[at] ^= 4;
    Folder::of(&files)
}

#[test]
fn a_damaged_statement() {
    // the text of number 3, in the tidied segment
    let folder = damaged("log-00000001-b", |b| find(b, b"a line\n"));
    let check = folder.run("check", &[]);
    assert_eq!(check.code, 1);
    let told = format!("DAMAGED log-00000001-b at 1504, 216 bytes: the text of statement 3, {}", hex(&id(103)));
    assert!(check.out.contains(&told), "{}", check.out);
    assert!(check.out.ends_with("NOT SOUND: 1 faults\n"), "{}", check.out);
    let list = folder.run("list", &[]);
    assert!(list.out.contains("damaged: 1 statements, and 0 places"), "{}", list.out);
    let line = list.out.lines().find(|l| l.contains(&hex(&id(103)))).unwrap();
    assert!(line.contains("  damaged  ") && line.trim_start().starts_with("3 "), "{line}");
    let show = folder.run("show", &["3"]);
    assert!(show.code == 1 && show.out.contains("damaged: its bytes do not match"), "{show:?}");
    let export = folder.run("export", &[]);
    assert_eq!(export.code, 1);
    let export = read_export(&export.out).unwrap();
    assert_eq!((export.lines.len(), &export.lines[2].state), (5, &State::Damaged));
}

#[test]
fn a_damaged_head() {
    let folder = damaged("log-00000001-b", |b| find(b, &id(103)));
    let check = folder.run("check", &[]);
    assert_eq!(check.code, 1);
    assert!(check.out.contains("DAMAGED log-00000001-b at 1504, 216 bytes: no record can be read here"), "{check:?}");
    assert!(check.out.ends_with("NOT SOUND: 1 faults\n"), "{}", check.out);
    let export = folder.run("export", &[]);
    let read = read_export(&export.out).unwrap();
    assert_eq!((export.code, read.lines.len(), read.unreadable), (1, 4, 1));
    assert_eq!(folder.run("show", &["3"]).code, 1);
}

/// The log's own reader does not tell of these.
#[test]
fn damage_only_the_tool_looks_for() {
    let header = damaged("log-00000002", |_| 512 + 20).run("check", &[]);
    assert!(header.code == 1 && header.out.contains("one of the two copies of its header"), "{header:?}");
    // the erasure's record: the row, then how many places it has
    let place = |b: &[u8]| find(b, &[&id(1)[..], &2u32.to_le_bytes()].concat()) + 32;
    let erasure = damaged("log-00000003", place).run("check", &[]);
    assert!(erasure.code == 1 && erasure.out.contains("in the erasure of row"), "{erasure:?}");
}

#[test]
fn damaged_facts_and_pieces() {
    let folder = damaged("own-00000001", |b| find(b, SECRET));
    let check = folder.run("check", &[]);
    assert!(check.code == 1 && check.out.contains("the value of a fact in space 3\n"), "{check:?}");
    let show = folder.run("show", &["--fact", "3", "text:a", "--print-the-secret-value"]);
    assert!(show.code == 1 && !show.out.contains("private"), "{show:?}");
    assert!(folder.run("list", &["--facts", "3"]).out.contains("damaged"));

    let piece = format!("bytes/00/{}", hex(&id(200)));
    let check = damaged(&piece, |_| 70_000).run("check", &[]);
    assert!(check.code == 1 && check.out.contains(&format!("DAMAGED {piece} at 65536: a block")), "{check:?}");
    assert!(check.out.ends_with("NOT SOUND: 1 faults\n"), "{}", check.out);

    let mut files = closed().files();
    files.get_mut(&piece).unwrap().truncate(50_000);
    let check = Folder::of(&files).run("check", &[]);
    assert!(check.code == 1 && check.out.contains(&format!("DAMAGED {piece} at 50000")), "{check:?}");
    files.remove(&piece);
    let folder = Folder::of(&files);
    let check = folder.run("check", &[]);
    assert!(check.code == 1 && check.out.contains("a piece whose file is missing"), "{check:?}");
    assert!(folder.run("show", &["--piece", &hex(&id(200))]).out.contains("it is not there"));
}

/// Everything but who names whom is there without an index, whether it is gone or damaged.
#[test]
fn no_index() {
    let sound = closed();
    let export = sound.run("export", &[]).out;
    let mut files = sound.files();
    files.remove("index");
    let gone = Folder::of(&files);
    let check = gone.run("check", &[]);
    assert!(check.code == 0 && check.out.contains("index: there is none"), "{check:?}");
    files.insert("index".into(), vec![9; 40_000]);
    let wrong = Folder::of(&files);
    let check = wrong.run("check", &[]);
    assert!(
        check.code == 1 && check.out.contains("DAMAGED index: it does not open (it has no sound head): "),
        "{check:?}"
    );
    let list = wrong.run("list", &[]);
    assert!(
        list.out.contains("the index does not open: it has no sound head. The next open makes a new one"),
        "{list:?}"
    );
    // a block that is read when it opens
    let mut index = sound.read("index");
    let len = index.len();
    index[3 * 4096..len].chunks_mut(4096).for_each(|block| block[100] ^= 1);
    files.insert("index".into(), index);
    let check = Folder::of(&files).run("check", &[]);
    let told = check.out.lines().find(|l| l.starts_with("DAMAGED index: it does not open (the block at ")).unwrap();
    assert!(told.contains(" does not match its checksum): damaged, or the power went"), "{check:?}");
    // every block, old or new, that knows this statement
    let mut index = sound.read("index");
    let places: Vec<_> = (0..index.len() - 32).filter(|i| index[*i..*i + 32] == id(103)).collect();
    places.iter().for_each(|i| index[*i] ^= 4);
    files.insert("index".into(), index);
    let block = Folder::of(&files);
    let check = block.run("check", &[]);
    assert!(check.code == 1 && check.out.contains("DAMAGED index at "), "{check:?}");
    assert!(
        check.out.contains("  a store that meets this makes its index again from the log, and the proofs"),
        "{check:?}"
    );
    for folder in [gone, wrong, block] {
        assert_eq!(folder.run("export", &[]).out, export);
        assert_eq!(folder.run("list", &[]).code, 0);
        let show = folder.run("show", &["3"]);
        assert!(show.code == 0 && show.out.contains("not known: "), "{show:?}");
    }
}

/// An index of another format, older or newer. It was not looked at, and that is said; a store of our own format that
/// does not open is damaged (`no_index`).
#[test]
fn an_index_of_another_format() {
    let sound = closed();
    let export = sound.run("export", &[]).out;
    // this fails when the format is raised: the tool's `FORMAT` has to follow
    let mut ours = sound.read("index");
    assert_eq!(ours[..8], *b"cegidx\0\x03");
    // both heads are of one time, and after a power cut one can be older: it is made here
    assert_eq!(ours[..512], ours[4096..][..512]);
    let before = u64::from_le_bytes(ours[8..16].try_into().unwrap()) - 1;
    ours[8..16].copy_from_slice(&before.to_le_bytes());
    let mut crc = crc32fast::Hasher::new();
    crc.update(&ours[..24]);
    crc.update(&ours[28..512]);
    ours[24..28].copy_from_slice(&crc.finalize().to_le_bytes());
    assert!(sound.run("check", &[]).out.ends_with("what was checked is sound\n"));
    let with = |ours: &[u8], format: u8, heads: &[usize]| {
        let mut index = ours.to_vec();
        for head in heads.iter().copied() {
            index[head + 7] = format;
            let mut crc = crc32fast::Hasher::new();
            crc.update(&index[head..head + 24]);
            crc.update(&index[head + 28..head + 512]);
            let crc = crc.finalize().to_le_bytes();
            index[head + 24..head + 28].copy_from_slice(&crc);
        }
        let mut files = sound.files();
        files.insert("index".into(), index);
        Folder::of(&files)
    };
    let of = |format| with(&ours, format, &[0, 4096]);
    // the head with the higher sequence number is the newer one: in one of the two
    // files the first, in the other the second
    let sequence = |index: &[u8], head: usize| u64::from_le_bytes(index[head + 8..head + 16].try_into().unwrap());
    let mut turned = ours.clone();
    let (first, second) = turned[..8192].split_at_mut(4096);
    first.swap_with_slice(second);
    let (newer, older) = if sequence(&ours, 0) > sequence(&ours, 4096) { (0, 4096) } else { (4096, 0) };
    for (index, newer, older) in [(&ours, newer, older), (&turned, older, newer)] {
        assert!(with(index, 3, &[]).run("check", &[]).out.ends_with("what was checked is sound\n"));
        let has_format_4 = |heads: &[usize]| {
            let check = with(index, 4, heads).run("check", &[]);
            check.out.contains("the index has format 4")
        };
        assert!(has_format_4(&[newer]) && !has_format_4(&[older]), "the newer head is at {newer}");
    }
    assert!(of(3).run("check", &[]).out.ends_with("what was checked is sound\n"), "the heads are written right");
    for (format, advice, not) in [
        (2, "the next open makes a new one", "A newer tool can read it"),
        (4, "A newer tool can read it", "the next open makes a new one"),
    ] {
        let folder = of(format);
        let check = folder.run("check", &[]);
        let note = format!("note: the index has format {format}, and this tool knows 3: the index was not checked");
        assert!(check.code == 0 && check.out.contains(&note), "{check:?}");
        assert!(check.out.contains(advice) && !check.out.contains(not), "{check:?}");
        assert!(check.out.ends_with("what was checked is sound. The index was not checked\n"), "{check:?}");
        assert!(!check.out.contains("checked is sound\n") && !check.out.contains("  compared: "), "{check:?}");
        assert_eq!(folder.run("export", &[]).out, export);
        assert!(folder.run("show", &["3"]).out.contains("proof of number 3: not known"));
        assert!(folder.run("list", &[]).out.contains("proofs: not known"));
    }
    // a head that is not sound says nothing: this is damage
    let mut files = of(2).files();
    let index = files.get_mut("index").unwrap();
    (index[100], index[4096 + 100]) = (!index[100], !index[4096 + 100]);
    let check = Folder::of(&files).run("check", &[]);
    assert!(check.code == 1 && check.out.contains("DAMAGED index: it does not open"), "{check:?}");
}

/// An index of the same place in the log that says something else.
#[test]
fn an_index_that_is_wrong() {
    let other = |text: &[u8], row: u64, key: &[u8]| {
        let folder = Folder::new();
        let store = open(&folder);
        put(&store, 101, row, text);
        put(&store, 102, 2, b"the last");
        fact(&store, 3, key, Some(b"value"));
        store.close().unwrap();
        folder.files()
    };
    let right = other(b"a text", 1, b"a");
    for (wrong, told) in [
        (other(b"a text", 5, b"a"), "number 1 has another row"),
        (other(b"a text", 5, b"a"), "the voices of a row: number 1 among the voices of row 0000000000000005"),
        (other(b"a text", 1, b"b"), "own facts: a fact in space 3 at 1024 of segment 1, and the log does not say so"),
    ] {
        let mut files = right.clone();
        files.insert("index".into(), wrong["index"].clone());
        let check = Folder::of(&files).run("check", &[]);
        assert!(check.code == 1 && check.out.contains(told), "{told}: {check:?}");
    }
    // an index that has more than the log
    let mut files = closed().files();
    files.get_mut("log-00000004").unwrap().truncate(1024);
    let check = Folder::of(&files).run("check", &[]);
    assert!(check.code == 1 && check.out.contains("DAMAGED log-00000004 at 1024, 104 bytes"), "{check:?}");
    // that is the log's fault and not the index's
    assert!(check.out.ends_with("NOT SOUND: 1 faults\n"), "{check:?}");
}

/// An index of another store, whose position fits by chance. The store takes nothing from it and says why, and so does the
/// tool.
#[test]
fn an_index_of_another_store() {
    let made = |salt: u64, text: &[u8]| {
        let folder = Folder::new();
        let store = open_salted(&folder, false, salt).0;
        put(&store, 101, 1, text);
        fact(&store, 3, b"a", Some(b"value"));
        close(&folder, store)
    };
    let (ours, other) = (made(7, b"a text"), made(9, b"others"));
    let mut files = ours.files();
    files.insert("index".into(), other.read("index"));
    let mixed = Folder::of(&files);
    let export = ours.run("export", &[]).out;
    let broke = open_saying(&Folder::of(&files), false).1.index_broke;
    assert_eq!(broke, Some(Broke::OtherLog));
    let check = mixed.run("check", &[]);
    let told = "DAMAGED index: it was made from the log of another store, or of logs that were lost since\nNOT SOUND: 1 faults\n";
    assert!(check.code == 1 && check.out.ends_with(told), "{check:?}");
    assert!(check.out.contains("note: the index was made from the log of another store, or of logs"), "{check:?}");
    assert!(!check.out.contains("Keep it: ") && !check.out.contains("  in full: "), "{check:?}");
    assert_eq!(mixed.run("export", &[]).out, export);
    // where one of the two logs was begun anew an index from before is known by the other
    for lost in ["log-00000001", "own-00000001"] {
        files = ours.files();
        files.get_mut(lost).unwrap().fill(0);
        let folder = Folder::of(&files);
        let store = open_salted(&folder, true, 11).0;
        files = close(&folder, store).files();
        files.insert("index".into(), ours.read("index"));
        let check = Folder::of(&files).run("check", &[]);
        assert!(!check.out.contains("another store"), "{lost}: {check:?}");
    }
    files = ours.files();
    files.get_mut("own-00000001").unwrap().fill(0);
    // and where no header can be read nobody can tell
    files.get_mut("log-00000001").unwrap().fill(0);
    files.insert("index".into(), other.read("index"));
    let check = Folder::of(&files).run("check", &[]);
    assert!(!check.out.contains("another store"), "{check:?}");
}

/// The files of a closed store without those of which `gone` says so, with its index and without. A store refuses
/// them.
fn without(gone: impl Fn(&str) -> bool) -> Vec<Folder> {
    let mut files = closed().files();
    files.retain(|name, _| !gone(name));
    let with = Folder::of(&files);
    files.remove("index");
    let folders = vec![with, Folder::of(&files)];
    for f in &folders {
        let copy = Folder::of(&f.files());
        let opened = Store::open_folder(&copy.0, Rules, Settings::default()).map(drop);
        assert!(matches!(opened, Err(Error::Lost { .. })), "{opened:?}");
    }
    folders
}

/// What a command says of lost logs: on the error output, and in the exit status.
fn says_lost(said: &Said, lost: &[&str]) {
    assert_eq!(said.code, 1, "{said:?}");
    for (log, file) in [("statements", "log-00000001"), ("own facts", "own-00000001")] {
        let told = format!("ceg-store: the log of {log} is lost ({file} cannot be read). This is what is left\n");
        assert_eq!(said.err.contains(&told), lost.contains(&file), "{said:?}");
    }
}

/// The check names the lost logs, and checks the rest: it finds this damage too.
fn checks_the_rest(folder: &Folder, lost: &[&str], rest: &str, damage: Option<(&str, usize, &str)>) {
    let check = folder.run("check", &[]);
    assert_eq!(check.code, 1, "{check:?}");
    for file in lost {
        assert!(check.out.contains(&format!("DAMAGED {file} at 0: the log of ")), "{check:?}");
    }
    assert!(check.out.contains(rest), "{check:?}");
    assert!(check.out.ends_with(&format!("NOT SOUND: {} faults\n", lost.len())), "{check:?}");
    if let Some((file, at, told)) = damage {
        let mut files = folder.files();
        files.get_mut(file).unwrap()[at] ^= 4;
        let check = Folder::of(&files).run("check", &[]);
        assert!(check.out.contains(told), "{told}: {check:?}");
        assert!(check.out.ends_with(&format!("NOT SOUND: {} faults\n", lost.len() + 1)), "{check:?}");
    }
}

/// A store refuses to open without one of its logs. The tool shows what is left, and says what is not.
#[test]
fn the_facts_are_lost() {
    let export = closed().run("export", &[]).out;
    for folder in without(|name| name.starts_with("own-")) {
        let lost = ["own-00000001"];
        let said = folder.run("export", &[]);
        says_lost(&said, &lost);
        assert_eq!(said.out, export, "all statements are there");
        let list = folder.run("list", &[]);
        says_lost(&list, &lost);
        assert!(list.out.contains("statements: 5\n") && list.out.contains("the next open refuses this store"));
        let show = folder.run("show", &["4"]);
        says_lost(&show, &lost);
        assert!(show.out.contains("  state        held\n"), "{show:?}");
        let text = |b: &[u8]| find(b, b"a line\n");
        let at = text(&folder.read("log-00000001-b"));
        checks_the_rest(
            &folder,
            &lost,
            "of them 5 statements",
            Some(("log-00000001-b", at, "the text of statement 3")),
        );
    }
}

#[test]
fn the_statements_are_lost() {
    let sound = closed();
    let (facts, pieces) = (sound.run("list", &["--facts", "3"]).out, sound.run("list", &["--pieces"]).out);
    let piece = format!("bytes/00/{}", hex(&id(200)));
    for folder in without(|name| name.starts_with("log-")) {
        let lost = ["log-00000001"];
        for (words, expected) in [(&["--facts", "3"][..], &facts), (&["--pieces"], &pieces)] {
            let list = folder.run("list", words);
            says_lost(&list, &lost);
            assert!(list.out.ends_with(&expected[..]), "{list:?}");
        }
        let list = folder.run("list", &[]);
        says_lost(&list, &lost);
        assert!(list.out.contains("    lost\n") && list.out.contains("\nstatements: 0\n"), "{list:?}");
        let show = folder.run("show", &["--fact", "3", "text:a", "--print-the-secret-value"]);
        says_lost(&show, &lost);
        assert!(show.out.contains("a private key"), "{show:?}");
        let export = folder.run("export", &[]);
        says_lost(&export, &lost);
        assert_eq!(read_export(&export.out).unwrap().lines, []);
        checks_the_rest(&folder, &lost, "100000 bytes of them read and sound", Some((&piece, 9, "a block of a piece")));
    }
}

/// Nothing is left of the logs but `own-first`, which there is once the first segment of facts was tidied away.
#[test]
fn both_logs_are_lost() {
    let folder = Folder::new();
    let store = open(&folder);
    fill(&store);
    while !folder.0.join("own-first").exists() {
        assert!(store.tidy_facts(false).unwrap());
    }
    let facts = store.facts(3, b"", 9).unwrap();
    let mut files = close(&folder, store).files();
    // while nothing is lost the first segments of facts are not missed
    let sound = Folder::of(&files);
    assert_eq!((facts, sound.run("check", &[]).code), (vec![b"a".to_vec()], 0));
    files.retain(|name, _| name == "own-first");
    let folder = Folder::of(&files);
    for (command, words) in [("list", &[][..]), ("list", &["--pieces"]), ("export", &[]), ("show", &["1"])] {
        let said = folder.run(command, words);
        assert_eq!(said.code, 1, "{said:?}");
        for log in ["the log of statements is lost (log-00000001", "the log of own facts is lost (own-0000000"] {
            assert!(said.err.contains(log), "{said:?}");
        }
    }
    let check = folder.run("check", &[]);
    assert!(check.code == 1 && check.out.contains("DAMAGED log-00000001 at 0: the log of statements"), "{check:?}");
    assert!(check.out.contains("the log of own facts") && check.out.ends_with("NOT SOUND: 2 faults\n"), "{check:?}");
    // an index that has seen a log is a sign of a store too, and any file of that name is none
    let index = Folder::of([(&"index".to_owned(), &sound.read("index"))]);
    let list = index.run("list", &[]);
    assert!(list.code == 1 && list.err.contains("the log of statements is lost"), "{list:?}");
    let other = Folder::of([(&"index".to_owned(), &vec![7; 5000])]);
    assert_eq!(other.run("list", &[]).code, 2);
    // files that are there and cannot be read are no less lost
    let zeros: Vec<_> = sound.files().into_iter().map(|(n, b)| (n, vec![0; b.len()])).collect();
    let said = Folder::of(zeros.iter().filter(|f| f.0.starts_with("own-0")).map(|f| (&f.0, &f.1))).run("list", &[]);
    assert!(said.code == 1 && said.err.contains("the log of own facts is lost (own-"), "{said:?}");
}

/// The record of a fact is lost, and the index knows of it. The index is right.
#[test]
fn an_index_that_knows_more() {
    let mut files = closed().files();
    let own = files.get_mut("own-00000001").unwrap();
    let at = find(own, SECRET);
    own[at - 60..at + 16].fill(0);
    let check = Folder::of(&files).run("check", &[]);
    let told = "DAMAGED own-00000001 at 1168, 80 bytes: no record";
    assert!(check.code == 1 && check.out.contains(told), "{check:?}");
    // and the value that it had taken the place of says that something newer is lost
    let older =
        "DAMAGED own-00000001 at 1024, 88 bytes: a fact in space 3 was overwritten here because something newer came";
    assert!(check.out.contains(older), "{check:?}");
    let between = "\n  sound before it: a fact written when 3 statements had come; behind it: a fact written when 3 statements had";
    assert!(check.out.contains(between), "{check:?}");
    assert!(check.out.ends_with("NOT SOUND: 2 faults\n"), "{check:?}");
}

/// The only header of a log is lost. The other log says the salt of the checksums, and all is there.
#[test]
fn a_lost_header() {
    let folder = Folder::new();
    let store = open(&folder);
    put(&store, 101, 1, &statement(&[], &[], 0, 0, b"a text"));
    fact(&store, 3, b"a", Some(SECRET));
    let sound = close(&folder, store);
    let export = sound.run("export", &[]).out;
    for file in ["log-00000001", "own-00000001"] {
        let mut files = sound.files();
        files.get_mut(file).unwrap()[..1024].fill(0);
        let folder = Folder::of(&files);
        let said = folder.run("export", &[]);
        assert!(said.code == 0 && said.out == export, "{said:?}");
        assert!(folder.run("list", &["--facts", "3"]).out.contains("13 bytes  61"));
        let check = folder.run("check", &[]);
        assert!(
            check.out.contains(&format!("DAMAGED {file} at 0, 1024 bytes: both copies of its header")),
            "{check:?}"
        );
        assert!(check.out.ends_with("NOT SOUND: 1 faults\n"), "{check:?}");
    }
}

/// How far each log goes, by its note and by its files.
#[test]
fn the_notes_of_the_newest_segments() {
    let sound = closed();
    let export = sound.run("export", &[]).out;
    let line = "newest segment of the log of ";
    let look = |files: &std::collections::BTreeMap<String, Vec<u8>>| {
        let folder = Folder::of(files);
        let check = folder.run("check", &[]);
        assert!(check.code < 2, "{check:?}");
        (check, folder)
    };
    for (name, log, newest) in [("newest-log", "statements", 4), ("newest-own", "own facts", 5)] {
        let has = |said: &Said, words: String| assert!(said.out.contains(&words), "{words}: {said:?}");
        // one copy damaged; both; the file gone; the note of the other log
        let mut files = sound.files();
        files.get_mut(name).unwrap()[13] ^= 1;
        let (check, _) = look(&files);
        has(&check, format!("{line}{log}: {newest}, as noted\n"));
        has(&check, format!("note: {name} has not two sound copies"));
        assert_eq!(check.code, 0, "{check:?}");
        files.get_mut(name).unwrap()[512 + 13] ^= 1;
        let both = files.clone();
        files.remove(name);
        let gone = files.clone();
        let other = if name == "newest-log" { "newest-own" } else { "newest-log" };
        files.insert(name.into(), files[other].clone());
        for files in [both, gone, files] {
            let (check, folder) = look(&files);
            has(&check, format!("{line}{log}: not noted, and the files end at {newest}\n"));
            has(&check, format!("DAMAGED {name} at 0"));
            if !files.contains_key(name) {
                has(&check, format!("DAMAGED {name} at 0: no sound note of the newest segment of this log (a power cut can do this on a disk that \
                      keeps no syncs)\n"));
            }
            assert!(check.out.ends_with("NOT SOUND: 1 faults\n"), "{check:?}");
            assert_eq!(folder.run("export", &[]).out, export);
        }
        // the newest segment is gone, with the index, which would know it too
        let segment = format!("{}-{newest:08}", if log == "statements" { "log" } else { "own" });
        let mut files = sound.files();
        files.remove(&segment).unwrap();
        files.remove("index").unwrap();
        let (check, _) = look(&files);
        has(&check, format!("{line}{log}: {newest} is noted, and the files end at {}\n", newest - 1));
        has(&check, format!("DAMAGED {segment} at 0: the file is missing\n"));
        // an older value in the log of facts says that something newer is lost
        let faults = if log == "statements" { 1 } else { 2 };
        assert!(check.out.ends_with(&format!("NOT SOUND: {faults} faults\n")), "{check:?}");
    }
}

/// A new segment was begun and not noted yet. That is no damage while nothing is in it.
#[test]
fn a_note_that_is_one_behind() {
    let sound = closed();
    let files = |more: usize| {
        let mut files = sound.files();
        // the note as it was one segment before
        let mut note = [&b"cegnewst"[..], &0u32.to_le_bytes(), &3u32.to_le_bytes()].concat();
        note.extend(crc32fast::hash(&note).to_le_bytes());
        let first = note.clone();
        note.resize(512, 0);
        note.extend(first);
        files.insert("newest-log".into(), note);
        // nothing was confirmed in the new one
        let segment = files.get_mut("log-00000004").unwrap();
        segment.truncate(1024 + more);
        let mut word = [&b"cegsures"[..], &0u32.to_le_bytes(), &4u32.to_le_bytes(), &1024u32.to_le_bytes()].concat();
        word.extend(&segment[24..32]);
        word.extend(crc32fast::hash(&word).to_le_bytes());
        for place in files.get_mut("confirmed").unwrap()[..1536].chunks_mut(512) {
            place[..word.len()].copy_from_slice(&word);
        }
        files.remove("index");
        Folder::of(&files).run("check", &[])
    };
    let check = files(0);
    assert!(check.out.contains("newest segment of the log of statements: 4, and 3 is noted\n"), "{check:?}");
    assert_eq!(check.code, 0, "{check:?}");
    let check = files(104);
    let told = "DAMAGED newest-log at 8, 8 bytes: it does not know of log-00000004";
    assert!(check.code == 1 && check.out.contains(told), "{check:?}");
    assert!(check.out.ends_with("NOT SOUND: 1 faults\n"), "{check:?}");
}

/// The note is lost, and so are more segments in a row than the log looks for. It ends before them, and the tool, which can
/// list the folder, names what is behind.
#[test]
fn segments_behind_the_end_of_the_log() {
    let folder = Folder::new();
    let store = open(&folder);
    (0..14).for_each(|n| put(&store, 100 + n, n, &statement(&[], &[], 0, 0, &[b'z'; 900])));
    let mut files = close(&folder, store).files();
    let last = files.keys().filter(|n| n.starts_with("log-")).count();
    assert!(last > 12, "{last}");
    files.remove("newest-log").unwrap();
    files.remove("index").unwrap();
    // that log's words of how far it was confirmed
    files.get_mut("confirmed").unwrap()[..1536].fill(0);
    (2..last).for_each(|n| _ = files.remove(&format!("log-{n:08}")).unwrap());
    let name = format!("log-{last:08}");
    // what a power cut leaves of a segment that was never finished, and files that are none
    files.insert("log-00000099".into(), vec![0; 700]);
    files.insert("log-0000009".into(), vec![1; 3000]);
    files.insert("log-00000098.old".into(), vec![1; 3000]);
    let folder = Folder::of(&files);
    let check = folder.run("check", &[]);
    let told =
        format!("DAMAGED {name}: the log of statements ends before this segment, so nobody sees what is in it\n");
    assert!(check.code == 1 && check.out.contains(&told), "{check:?}");
    assert_eq!(check.out.matches("ends before this segment").count(), 1, "{check:?}");
    let note = "note: 1 files of segments lie behind the end of their log, and are not shown";
    assert!(folder.run("list", &[]).out.contains(note));
    assert!(folder.run("export", &[]).err.contains(note));
}

#[test]
fn lost_files() {
    // a file that ends too early is seen by what the next one says of it
    let mut files = closed().files();
    files.get_mut("log-00000003").unwrap().truncate(1024);
    let check = Folder::of(&files).run("check", &[]);
    assert!(check.code == 1 && check.out.contains("DAMAGED log-00000003 at 1024, 976 bytes"), "{check:?}");

    let mut files = closed().files();
    files.remove("log-00000002");
    let folder = Folder::of(&files);
    let check = folder.run("check", &[]);
    assert!(check.code == 1 && check.out.contains("DAMAGED log-00000002 at 0"), "{check:?}");
    let export = folder.run("export", &[]);
    assert_eq!((export.code, read_export(&export.out).unwrap().unreadable), (1, 1));
    assert!(folder.run("list", &[]).out.contains("log-00000002    missing"));
}

/// A copy of a store in which segment 3 is being tidied, so many steps far, or done. True: there are more steps.
fn tidying(sound: &Folder, steps: usize, finish: bool) -> (Folder, bool) {
    let folder = Folder::of(&sound.files());
    let files = std::sync::Arc::new(SystemFiles::new(&folder.0).unwrap());
    let mut log = Log::open(files, log::Settings::default(), <(Position, Position)>::default()).unwrap().0;
    let covers = log.covers().0;
    let mut tidying = log.begin_tidy(3, covers).unwrap();
    let more = (0..steps).fold(true, |_, _| tidying.step().unwrap());
    if finish {
        log.finish_tidy(&mut tidying).unwrap().unwrap();
    }
    (Folder::of(&folder.files()), more)
}

/// A copy of a store after something was done to its log alone, so that its index does not know of it yet.
fn with_log(sound: &Folder, change: impl FnOnce(&mut Log<SystemFiles>)) -> Folder {
    let folder = Folder::of(&sound.files());
    let files = std::sync::Arc::new(SystemFiles::new(&folder.0).unwrap());
    let settings = log::Settings { statements: 2100, facts: 1400, salt: Some(7), begin_lost_anew: false };
    let mut log = Log::open(files, settings, <(Position, Position)>::default()).unwrap().0;
    change(&mut log);
    drop(log);
    Folder::of(&folder.files())
}

/// The place of a statement, by the log.
fn place(log: &Log<SystemFiles>, number: u64) -> At {
    let mut at = None;
    log.walk(Default::default(), &Rules, &mut |c| {
        at = c.entries.iter().find(|e| e.number == number).map(|e| e.at).or(at);
        Ok(())
    })
    .unwrap();
    at.unwrap()
}

/// One voice of a row is erased, and the others stay: its text is gone, and theirs is there.
#[test]
fn one_erased_voice() {
    let folder = Folder::new();
    let store = open(&folder);
    let texts =
        ["the first voice", "the second voice", "the third voice"].map(|t| statement(&[2], &[4], 1, 0, t.as_bytes()));
    texts.iter().zip(101..).for_each(|(b, n)| put(&store, n, 1, b));
    let sound = close(&folder, store);
    let folder = with_log(&sound, |log| {
        let at = place(log, 2);
        log.erase_voice(&id(1), 2, at, &Rules).unwrap();
    });
    let show = folder.run("show", &[&hex(&id(1))]);
    assert!(show.code == 0 && show.out.contains("the first voice") && show.out.contains("the third voice"), "{show:?}");
    assert!(show.out.contains("  state        erased, this voice by itself, 75 bytes kept"), "{show:?}");
    let voice = |n: u64, state: &str| format!("           {n}  statement {}  {state}\n", hex(&id(100 + n)));
    let voices = [voice(1, "held"), voice(2, "erased, this voice by itself"), voice(3, "held")].concat();
    assert!(show.out.contains(&format!("voices of the row, by the log: 3\n{voices}")), "{show:?}");
    let list = folder.run("list", &[]);
    assert!(list.out.contains(&format!("{}  this voice by itself\n", hex(&id(102)))), "{list:?}");
    assert_eq!(list.out.matches("this voice by itself").count(), 1);
    assert!(list.out.contains("rows: 1, of them with an erased voice: 1"), "{list:?}");
    let export = read_export(&folder.run("export", &[]).out).unwrap();
    let states: Vec<_> = export.lines.into_iter().map(|l| l.state).collect();
    assert_eq!(states, [State::Held(texts[0].clone()), State::Erased, State::Held(texts[2].clone())]);
    // the index is told of it in memory, and says the same
    let check = folder.run("check", &[]);
    assert!(check.code == 0 && check.out.contains("and 0 erasures, and 1 erasures of one voice\n"), "{check:?}");
    for said in [&show, &list, &check] {
        assert!(!said.out.contains("the second voice") && !said.out.contains(&hex(b"the second voice")));
    }
    // then the whole row: nothing says "by itself" any more, and a voice that comes later is held
    let folder = with_log(&folder, |log| {
        let places = [1, 2, 3].map(|n| place(log, n));
        log.erase(&id(1), &places, &Rules).unwrap();
        let bytes = &texts[0];
        log.put(&[Put { statement: id(104), row: id(1), first_held: 1, bytes }], &Rules).unwrap();
    });
    let show = folder.run("show", &[&hex(&id(1))]).out;
    let voices = [voice(1, "erased"), voice(2, "erased"), voice(3, "erased"), voice(4, "held")].concat();
    assert!(show.contains(&voices), "{show}");
    assert_eq!(folder.run("check", &[]).code, 0);

    // its record is damaged: the row and the number are said, and the statement still says that it is erased
    let mut files = with_log(&sound, |log| {
        let at = place(log, 2);
        log.erase_voice(&id(1), 2, at, &Rules).unwrap();
        log.put(&[Put { statement: id(105), row: id(5), first_held: 1, bytes: b"" }], &Rules).unwrap();
    })
    .files();
    let what = [&2u64.to_le_bytes()[..], &id(1), &1u32.to_le_bytes()].concat();
    let (name, at) = files.iter().find_map(|(n, b)| Some((n.clone(), b.windows(44).position(|w| w == what)?))).unwrap();
    files.get_mut(&name).unwrap()[at + 41] ^= 4;
    let folder = Folder::of(&files);
    let check = folder.run("check", &[]);
    let told = format!("the place in the erasure of number 2, a voice of row {}", hex(&id(1)));
    assert!(check.code == 1 && check.out.contains(&told), "{check:?}");
    assert!(folder.run("show", &["2"]).out.contains("  state        erased"));
}

/// The power went after the mark of an erased statement was written and before all of its text was gone.
#[test]
fn text_behind_a_mark() {
    const TEXT: &str = "a part of the text that was to go";
    let mut files = closed().files();
    let b = files.get_mut("log-00000001-b").unwrap();
    // number 1: a head of 120 bytes, 75 kept, and zeros to 200. The text would be in those
    let at = 1024 + 120 + 75;
    assert!(b[at..1024 + 200].iter().all(|b| *b == 0));
    b[at..at + 5].copy_from_slice(&TEXT.as_bytes()[..5]);
    let folder = Folder::of(&files);
    let check = folder.run("check", &[]);
    let told =
        "DAMAGED log-00000001-b at 1024, 200 bytes: statement 1 is erased, and a part of its text is still there\n";
    assert!(check.code == 1 && check.out.contains(told), "{check:?}");
    assert!(folder.run("list", &[]).out.contains(&format!("{}  its text is still in the file", hex(&id(101)))));
    let show = folder.run("show", &["1"]).out;
    assert!(show.contains("its text is still in the file: the erasure was not finished"), "{show}");
}

/// A record that a newer program wrote. It is sound, and nobody here knows what it says; the rest is checked.
#[test]
fn a_record_of_an_unknown_kind() {
    let mut files = closed().files();
    let b = files.get_mut("log-00000004").unwrap();
    // the word that a segment was tidied is the first record of this segment, with a head of 48 bytes
    let at = 1024;
    assert_eq!((b[at], b[at + 1]), (0xCE, 6));
    b[at + 1] = 9;
    let mut crc = crc32fast::Hasher::new();
    crc.update(&7u64.to_le_bytes());
    crc.update(&4u32.to_le_bytes());
    crc.update(&(at as u32).to_le_bytes());
    crc.update(&b[at..at + 20]);
    crc.update(&b[at + 40..at + 48]);
    let crc = crc.finalize().to_le_bytes();
    b[at + 20..at + 24].copy_from_slice(&crc);
    let folder = Folder::of(&files);
    let check = folder.run("check", &[]);
    let told = "NOT KNOWN log-00000004 at 1024, 48 bytes: a sound record of kind 9, which this tool does not know. A newer one may\n";
    assert!(check.code == 1 && check.out.contains(told), "{check:?}");
    assert!(check.out.ends_with("NOT SOUND: 1 faults\n") && !check.out.contains("DAMAGED"), "{check:?}");
    assert!(check.out.contains("4 segments, 14 records, of them 5 statements"), "it goes on: {check:?}");
    assert_eq!(folder.run("export", &[]).out, closed().run("export", &[]).out);
}

/// The log of statements was lost, and a store went on without it: the new one begins behind the old, and that is no
/// damage. The files of the old one are set aside: they stay, and are no part of what is shown.
#[test]
fn a_log_that_begins_later() {
    let mut files = closed().files();
    let old = files.iter().filter(|f| f.0.starts_with("log-")).map(|f| f.0.clone()).collect::<Vec<_>>();
    assert!(old.len() > 1);
    for name in &old {
        files.get_mut(name).unwrap().fill(0);
    }
    let folder = Folder::of(&files);
    let list = folder.run("list", &[]);
    assert!(
        list.code == 1 && list.err.contains("the log of statements is lost (log-00000004 cannot be read)"),
        "{list:?}"
    );
    assert!(list.out.contains("Told to go on without what is lost, it would"), "{list:?}");
    assert!(!list.out.contains("  remove "), "{list:?}");
    let would = "files of the log of statements that was lost, the next open would set aside: 4\n  log-00000001-b  ";
    assert!(list.out.contains(would) && !list.out.contains("begun anew. "), "{list:?}");
    assert!(!list.out.contains("a tidying was interrupted"), "{list:?}");

    let mut settings = Settings::default();
    settings.log.begin_lost_anew = true;
    let store = Store::open_folder(&folder.0, Rules, settings).unwrap().0;
    put(&store, 301, 1, b"");
    let folder = close(&folder, store);
    let mut files = folder.files();
    assert!(
        files.contains_key("log-first")
            && files.contains_key("log-00000005")
            && old.iter().all(|n| files.contains_key(n))
    );
    let folder = Folder::of(&files);
    let (list, check) = (folder.run("list", &[]), folder.run("check", &[]));
    assert_eq!((list.code, check.code), (0, 0), "{check:?}");
    assert!(list.out.contains("segments of statements: 1\n  log-00000005  "), "{list:?}");
    assert!(list.out.contains("\nstatements: 1\n") && !list.out.contains("  remove "), "{list:?}");
    let len = files["log-00000002"].len();
    let bytes: usize = old.iter().map(|name| files[name].len()).sum();
    let note = format!(
        "note: the log of statements was lost and begun anew. 4 files of the lost one, {bytes} bytes, are set aside: no store"
    );
    assert!(list.out.contains(&note) && check.out.contains(&note), "{list:?}");
    assert!(check.out.contains("Old files of it are brought back into a copy only: an open can take one"), "{check:?}");
    assert!(list.out.contains("files of the log of statements that was lost, set aside: 4\n"), "{list:?}");
    assert!(list.out.contains(&format!("\n  log-00000002    {len:>12} bytes\n")), "{list:?}");
    assert!(check.out.ends_with("what was checked is sound. But a log was lost before, see above\n"), "{check:?}");
    let show = folder.run("show", &["--aside", "log-00000002"]);
    assert!(show.code == 1 && show.out.ends_with("0 records can be read, and 1 places cannot\n"), "{show:?}");
    // somebody found the old ones again: what is in them is told, but no text, and they are still no part of the log
    for name in &old {
        files.insert(name.clone(), closed().read(name));
    }
    let folder = Folder::of(&files);
    let show = folder.run("show", &["--aside", "log-00000002"]);
    assert!(
        show.code == 0 && show.out.contains("\n  statement 4, first held 1700000000104, 300 bytes, whole, at "),
        "{show:?}"
    );
    let show = folder.run("show", &["--aside", "log-00000001-b"]);
    assert!(show.out.contains(" bytes, overwritten, at ") && show.out.contains(&hex(&id(101))), "{show:?}");
    assert!(!show.out.contains("a line") && !show.out.contains(&hex(b"a line")), "{show:?}");
    assert!(folder.run("list", &[]).out.contains("\nstatements: 1\n"));
    for no in ["log-00000005", "log-00000009", "index", "../log-00000001"] {
        let show = folder.run("show", &["--aside", no]);
        assert!(show.code == 1 && show.out == "no file of this name is set aside. See list\n", "{no}: {show:?}");
    }
    assert_eq!(read_export(&folder.run("export", &[]).out).unwrap().unreadable, 0);
}

/// The process is killed after each step of a tidying, before the log says that it is done.
#[test]
fn an_unfinished_tidying() {
    let sound = closed();
    let export = sound.run("export", &[]).out;
    let (old, new) = ("log-00000003", "log-00000003-b");
    let after = |steps| tidying(&sound, steps, false);
    let (mut steps, mut begun, mut more) = (0, 0, true);
    while more {
        let folder;
        (folder, more) = after(steps);
        let is_there = folder.0.join(new).exists();
        begun += usize::from(is_there);
        for command in ["list", "check"] {
            let said = folder.run(command, &[]);
            assert_eq!(said.code, 0, "{steps} steps: {said:?}");
            let told = said.out.contains(&format!("  remove {new}: a tidying was interrupted"));
            assert_eq!(told, is_there, "{steps} steps: {said:?}");
        }
        let list = folder.run("list", &[]).out;
        assert!(list.contains(&format!("  {old}  ")) && !list.contains(&format!("  {new}  ")), "{list}");
        assert_eq!(folder.run("export", &[]).out, export, "{steps} steps");
        steps += 1;
    }
    assert!(begun > 2, "{begun} of {steps} steps have the new file");
}

/// Two files for a segment or one, a note or none: which file counts, what the next open does, and whether it is
/// damage. The export is the same in all of them.
#[test]
fn which_file_of_a_segment_counts() {
    let sound = closed();
    let export = sound.run("export", &[]).out;
    let (old, new) = ("log-00000003", "log-00000003-b");
    let mut last = 0;
    while tidying(&sound, last, false).1 {
        last += 1;
    }
    let finished = tidying(&sound, last, false).0.files();
    let no_header = tidying(&sound, last - 1, false).0.files();
    assert!(finished[new][..1024] != [0; 1024] && no_header[new][..1024] == [0; 1024]);
    // the log has said that it is done, and the old file is not removed yet
    let mut done = tidying(&sound, last, true).0.files();
    assert!(!done.contains_key(old));
    done.insert(old.into(), sound.read(old));

    for (state, files, counts, goes) in [
        ("finished", &finished, old, Some(new)),
        ("no header", &no_header, old, Some(new)),
        ("done", &done, new, Some(old)),
        ("one file", &sound.files(), old, None),
    ] {
        for (note, damaged) in [("sound", 0), ("one copy", 1), ("no copy", 2), ("zeros", 2), ("gone", 2)] {
            let mut files = files.clone();
            let b = files.get_mut("tidying").unwrap();
            match note {
                "one copy" => b[9] ^= 1,
                "no copy" => [9, 512 + 9].iter().for_each(|i| b[*i] ^= 1),
                "zeros" => b.fill(0),
                "gone" => _ = files.remove("tidying"),
                _ => {}
            }
            let folder = Folder::of(&files);
            let is_damage = damaged == 2 && goes.is_some();
            for command in ["list", "check"] {
                let said = folder.run(command, &[]);
                let why = format!("{state}, note {note}: {said:?}");
                assert_eq!(said.code, i32::from(is_damage && command == "check"), "{why}");
                let removes: Vec<_> = said.out.lines().filter(|l| l.starts_with("  remove ")).collect();
                let expected = goes
                    .map(|f| format!("  remove {f}: a tidying was interrupted, and the segment's other file counts"));
                assert_eq!(removes, expected.iter().collect::<Vec<_>>(), "{why}");
                let noted = said.out.contains("note: tidying has not two sound copies");
                assert_eq!(noted, damaged > 0 && note != "gone", "{why}");
                // it is written again
                let mended = said.out.contains("  write in tidying") || said.out.contains("  make tidying");
                assert_eq!(mended, damaged > 0, "{why}");
                let told = said.out.contains("no sound note of the last tidying, and a segment with two files\n");
                assert_eq!(told, is_damage && command == "check", "{why}");
            }
            let list = folder.run("list", &[]).out;
            let shown = |name: &str| list.contains(&format!("\n  {name}  "));
            assert!(shown(counts) && !goes.is_some_and(shown), "{state}, note {note}: {list}");
            assert_eq!(folder.run("export", &[]).out, export, "{state}, note {note}");
        }
    }

    // the note is sound and of another segment: the open does not look at this one
    let mut files = sound.files();
    files.insert("log-00000002-b".into(), files["log-00000002"].clone());
    let check = Folder::of(&files).run("check", &[]);
    let told = "DAMAGED log-00000002-b: log-00000002 is there too, and an open leaves both\n";
    assert!(check.code == 1 && check.out.contains(told), "{check:?}");
}

#[test]
fn wrong_words() {
    let folder = closed();
    for (command, words) in [
        ("list", &["--from"][..]),
        ("list", &["--from", "x"]),
        ("list", &["more"]),
        ("list", &["--facts", "65535"]),
        ("show", &[]),
        ("show", &["12ab"]),
        ("show", &["--fact", "3"]),
        ("show", &["--fact", "3", "xyz"]),
        ("show", &["1", "2"]),
        ("check", &["--repair"]),
        ("export", &["--limit", "3"]),
        ("repair", &[]),
    ] {
        let said = folder.run(command, words);
        assert_eq!((said.code, &said.out[..]), (2, ""), "{command} {words:?}: {said:?}");
        assert!(said.err.starts_with("ceg-store: "), "{said:?}");
    }
    let empty = Folder::new();
    assert_eq!(empty.run("list", &[]).code, 2);
    assert!(empty.files().is_empty());
    let nowhere = Folder(empty.0.join("nowhere"));
    assert_eq!(nowhere.run_only("list", &[]).code, 2);
    assert!(!nowhere.0.exists());
    assert_eq!(said(tool().arg("help").output().unwrap()).code, 0);
    assert_eq!(said(tool().output().unwrap()).code, 2);
}

#[test]
fn ids_are_read_as_ids() {
    // an id of digits alone is an id, not a number
    let folder = Folder::new();
    let store = open(&folder);
    let digits: Id = [0x12; 32];
    store.put(&[Put { statement: digits, row: digits, first_held: 0, bytes: b"" }]).unwrap();
    let folder = close(&folder, store);
    let show = folder.run("show", &[&hex(&digits)]);
    assert!(show.code == 0 && show.out.contains("number       1"), "{show:?}");
}

/// How long each command takes. `ROWS=n cargo test --release --test tool_commands how_long -- --ignored --nocapture`
#[test]
#[ignore = "a measurement"]
fn how_long_it_takes() {
    let folder = Folder::new();
    let store = Store::open_folder(&folder.0, Rules, Settings::default()).unwrap().0;
    let rows = store_common::env("ROWS", 100_000);
    for batch in 0..rows / 1000 {
        let all: Vec<_> = (batch * 1000..(batch + 1) * 1000)
            .map(|n| (id(n), statement(&[n as u8], &[n as u8], 1, 0, &[n as u8; 1000])))
            .collect();
        let puts = all.iter().map(|(id, bytes)| Put { statement: *id, row: *id, first_held: 1, bytes });
        store.put(&puts.collect::<Vec<_>>()).unwrap();
    }
    store.close().unwrap();
    for (command, words) in [("list", &[][..]), ("show", &["7"]), ("check", &[]), ("export", &[])] {
        let begin = std::time::Instant::now();
        let mut child = folder.command(command, words).spawn().unwrap();
        let n = std::io::copy(&mut child.stdout.take().unwrap(), &mut std::io::sink()).unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(0));
        println!("{command}: {:?}, {n} bytes written", begin.elapsed());
    }
}

/// Give the headers of a segment the number of another format, in these copies, under a checksum that is right.
fn with_number(folder: &Folder, name: &str, number: u8, copies: &[usize]) {
    let mut file = folder.read(name);
    for h in copies.iter().map(|copy| copy * 512) {
        file[h + 7] = number;
        let crc = crc32fast::hash(&file[h..h + 44]).to_le_bytes();
        file[h + 44..h + 48].copy_from_slice(&crc);
    }
    folder.write(name, &file);
}

/// A log of a newer format is not called damaged, in whichever segment it says so. A store asks the newest only, and that
/// one may be damaged.
#[test]
fn a_newer_log() {
    let sound = closed();
    let commands = [("check", &[][..]), ("list", &[]), ("list", &["--pieces"]), ("show", &["1"]), ("export", &[])];
    for name in ["log-00000001-b", "log-00000002", "log-00000004", "own-00000001", "own-00000005"] {
        for copies in [&[0, 1][..], &[0], &[1]] {
            for newest_is_lost in [false, true] {
                let folder = Folder::of(&sound.files());
                let newest = if name.starts_with("log") { "log-00000004" } else { "own-00000005" };
                if newest_is_lost && name != newest {
                    folder.write(newest, &[0; 1024]);
                }
                with_number(&folder, name, b'2', copies);
                if copies.len() == 1 {
                    // the other copy cannot be read
                    let mut file = folder.read(name);
                    file[(1 - copies[0]) * 512 + 20] ^= 1;
                    folder.write(name, &file);
                }
                for (command, words) in commands {
                    let said = folder.run(command, words);
                    let expected = format!(
                        "ceg-store: this store was written by a newer program, and this tool is too old for it: {name} \
                         has format 2, and this tool knows 1. Nothing else was looked at\n"
                    );
                    assert!(said.code == 2 && said.out.is_empty() && said.err == expected, "{command}: {said:?}");
                }
            }
        }
    }
    // the same number under a checksum that is not right is damage, and so is a number that is lower
    let folder = Folder::of(&sound.files());
    let mut file = folder.read("log-00000002");
    file[7] = b'2';
    folder.write("log-00000002", &file);
    let check = folder.run("check", &[]);
    assert!(
        check.code == 1 && check.out.contains("DAMAGED log-00000002 at 0, 1024 bytes: one of the two"),
        "{check:?}"
    );
    let folder = Folder::of(&sound.files());
    with_number(&folder, "log-00000002", b'0', &[0]);
    assert!(folder.run("check", &[]).out.contains("one of the two copies of its header"));
}

/// Files of bytes whose record is gone are told by hash and length, the same that an open of the store tells.
#[test]
fn files_of_bytes_without_a_record() {
    let folder = Folder::new();
    let store = open(&folder);
    fill(&store);
    store.put_piece(&id(201), 70, &mut &[1; 70][..]).unwrap();
    store.put_piece(&id(0xFF), 5, &mut &[2; 5][..]).unwrap();
    let folder = close(&folder, store);
    let name = |hash: &Id| format!("bytes/{:02x}/{}", hash[0], hex(hash));
    let listed = |out: &str| -> Vec<(String, u64)> {
        let lines = out.lines().skip_while(|l| !l.starts_with("files of bytes that no record names: ")).skip(1);
        let words = lines.map(|l| l.split_whitespace().collect::<Vec<_>>()).take_while(|w| w.len() == 3);
        words.map(|w| (w[2].to_owned(), w[0].parse().unwrap())).collect()
    };
    // nothing is lost: nothing is told
    let (list, check) = (folder.run("list", &["--pieces"]), folder.run("check", &[]));
    assert!(!list.out.contains("no record names") && !check.out.contains("no record names"), "{list:?}");

    // one more than there are records, an empty one, and two whose names are none of a store's
    folder.write(&name(&[9; 32]), &[3; 11]);
    folder.write(&name(&[8; 32]), &[]);
    folder.write("bytes/00/a note", b"by hand");
    folder.write(&format!("bytes/07/{}", hex(&[9; 32])), b"in another folder");
    let list = folder.run("list", &["--pieces"]);
    assert_eq!(listed(&list.out), [(hex(&[9; 32]), 11)]);
    assert!(list.code == 0 && list.out.contains("large pieces of bytes: 3\n"), "{list:?}");
    let check = folder.run("check", &[]);
    assert!(check.code == 1 && check.out.contains("note: 1 files of bytes, together 11 bytes, that no"), "{check:?}");
    // nothing else is wrong, so either somebody put it there or a record is lost without a trace
    let told = format!("DAMAGED {}: no record names it, or any other", name(&[9; 32]));
    assert!(check.out.contains(&told) && check.out.ends_with("NOT SOUND: 1 faults\n"), "{check:?}");
    assert!(check.out.contains("note: 2 files with something in them under bytes/ whose names are none"), "{check:?}");

    // the facts are lost, with the index and without
    for index in [true, false] {
        let mut files = folder.files();
        files.retain(|name, _| !name.contains("own") && (index || name != "index"));
        let folder = Folder::of(&files);
        let list = folder.run("list", &["--pieces"]);
        assert!(list.code == 1 && list.out.contains("large pieces of bytes: 0\n"), "{list:?}");
        let copy = Folder::of(&files);
        let (_store, opening) = open_saying(&copy, true);
        let Unrecorded::Files(mut told) = opening.unrecorded else { panic!("{:?}", opening.unrecorded) };
        told.sort();
        let told: Vec<_> = told.iter().map(|(hash, n)| (hex(hash), *n)).collect();
        // The tool lists what the log names. The store takes the names along from an index that it can still read, and
        // then only the file is told of that never had a record.
        let of_log = listed(&list.out);
        assert_eq!((told.len(), of_log.len()), (if index { 1 } else { 4 }, 4));
        assert!(told.iter().all(|f| of_log.contains(f)));
        assert!(folder.run("check", &[]).out.contains("note: 4 files of bytes, together 100086 bytes, that no"));
    }

    // a file that has to go is one the log knows: the next open removes it
    let folder = with_log(&folder, |log| {
        let mut writer = log.begin_piece(&[7; 32], 100, &|_, _| Ok(None)).unwrap().0.unwrap();
        writer.write(&[1; 50]).unwrap();
    });
    let list = folder.run("list", &["--pieces"]);
    assert!(folder.files().contains_key(&name(&[7; 32])) && listed(&list.out).len() == 1, "{list:?}");
}

/// A store that gave a damaged fact up says so for ever, in its words for an index that still names it and for none.
#[test]
fn the_store_has_said_that_facts_were_lost() {
    const SAID: &str = "note: this store has said that ";
    let sound = closed();
    for (command, words) in [("check", &[][..]), ("list", &[]), ("list", &["--facts", "3"])] {
        assert!(!sound.run(command, words).out.contains(SAID), "{command}");
    }
    let folder = damaged("own-00000001", |b| find(b, SECRET) - 20);
    let store = open(&folder);
    while folder.files().contains_key("own-00000001") {
        assert!(store.tidy_facts(true).unwrap());
    }
    let indexed = close(&folder, store);
    let names = |folder: &Folder| ["facts-indexed", "facts-lost"].map(|n| folder.files().contains_key(n));
    assert_eq!(names(&indexed), [true, false]);
    let says = |folder: &Folder, what: &str| {
        for (command, words) in
            [("check", &[][..]), ("list", &[]), ("list", &["--facts", "3"]), ("list", &["--pieces"])]
        {
            let said = folder.run(command, words);
            let notes: Vec<_> = said.out.lines().filter(|l| l.starts_with(SAID)).collect();
            assert!(notes.len() == 1 && notes[0].contains(what), "{command} {words:?}: {said:?}");
        }
        let show = folder.run("show", &["--fact", "3", "text:a"]);
        assert!(show.code == 1 && show.out.contains(what) && show.out.ends_with("there is no such fact\n"), "{show:?}");
    };
    says(
        &indexed,
        "only its index still names. They are known as long as that index is kept, so do not remove it. This",
    );
    // also without the note that says where the facts begin
    let mut files = indexed.files();
    assert!(files.remove("own-first").is_some());
    let check = Folder::of(&files).run("check", &[]);
    assert!(check.out.contains("  1 facts are lost in the log") && !check.out.contains("DAMAGED index"), "{check:?}");
    let last = "what was checked is sound. But facts were lost before, see above\n";
    let check = indexed.run("check", &[]);
    assert!(check.code == 0 && check.out.ends_with(last), "the index is right: {check:?}");
    assert!(check.out.contains("  1 facts are lost in the log, and only this index"), "{check:?}");
    // if the store has not said it, nobody knows why the index has it, and it is told as before
    let mut files = indexed.files();
    assert!(files.remove("facts-indexed").is_some() && files.remove("facts-indexed-2").is_some());
    let check = Folder::of(&files).run("check", &[]);
    assert!(check.code == 1 && check.out.contains("DAMAGED index: own facts: a fact in space 3 at"), "{check:?}");

    // nor is it that if the log has the key elsewhere, or the place is in a segment that is there
    for (key, segment) in [(&[0, 1][..], 1), (b"none", 6)] {
        let folder = Folder::of(&indexed.files());
        let space = if key == b"none" { 3 } else { 4 };
        let mut index = RedbIndex::open(SystemFiles::new(&folder.0).unwrap()).unwrap();
        let (covers, covers_facts, _) = index.covers();
        let at = At { segment, offset: 1024, len: 48 };
        let facts = vec![Fact::Put(space, key.to_vec(), at)];
        index.add(&Commit { facts, covers, covers_facts, ..Commit::default() }).unwrap();
        index.flush().unwrap();
        drop(index);
        let check = Folder::of(&folder.files()).run("check", &[]);
        let told =
            format!("DAMAGED index: own facts: a fact in space {space} at 1024 of segment {segment}, and the log");
        assert!(check.code == 1 && check.out.contains(&told), "{check:?}");
        assert!(check.out.contains("  1 facts are lost in the log"), "{check:?}");
    }

    let mut files = indexed.files();
    files.remove("index");
    let without = Folder::of(&files);
    says(&without, "that index is not used here: what is not there may have been");
    let check = without.run("check", &[]);
    assert!(check.code == 0 && check.out.ends_with(last), "{check:?}");

    // the store opens without that index: now it says it itself, whatever is in the file
    let lost = close(&without, open(&without));
    assert_eq!(names(&lost), [true, true]);
    for gone in ["facts-lost", "facts-lost-2"] {
        let mut files = lost.files();
        assert!(files.remove(gone).is_some());
        says(&Folder::of(&files), "facts were lost: what is not there may have been");
    }
    lost.write("facts-lost", b"");
    lost.write("facts-lost-2", b"");
    says(&lost, "facts were lost: what is not there may have been");
    let check = lost.run("check", &[]);
    assert!(check.code == 0 && check.out.ends_with(last), "{check:?}");
}

/// The place of a record by a byte in it: the last head before that. Its head is found by its first two bytes and its place.
fn head_before(b: &[u8], at: usize, kind: u8) -> usize {
    (1024..=at).rev().find(|i| i % 8 == 0 && b[*i] == 0xCE && b[i + 1] == kind).unwrap()
}

/// Damage the head of the record that has this in it, and open the store: it writes over what it cannot read, by a record
/// of kind 8. Gives the folder, and where that is.
fn written_over(folder: &Folder, name: &str, kind: u8, what: &[u8]) -> (Folder, usize) {
    let mut files = folder.files();
    let b = files.get_mut(name).unwrap();
    let at = head_before(b, find(b, what), kind);
    b[at + 9] ^= 1;
    // without the index the open reads all of the log
    files.remove("index");
    let before = Folder::of(&files);
    let check = before.run("check", &[]);
    let told = format!("DAMAGED {name} at {at}, ");
    let line = check.out.lines().find(|l| l.starts_with(&told)).unwrap_or_else(|| panic!("{told}: {check:?}"));
    assert!(line.ends_with("no record can be read here. A store that reads this writes over it"), "{line}");
    let after = close(&before, open(&before));
    let b = after.read(name);
    assert_eq!((b[at], b[at + 1]), (0xCE, 8), "the store wrote no record of kind 8");
    (after, at)
}

const WRITTEN_OVER: &str = "nothing can be read here. What was here was damaged or erased, and a store wrote over it";

/// What a store writes over a place it cannot read is told as that, at its place, in either log.
#[test]
fn a_place_that_was_written_over() {
    let sound = closed();
    let whole = sound.run("export", &[]).out;
    // a statement alone in its commit
    let (folder, at) = written_over(&sound, "log-00000002", 1, &[0xFF; 300]);
    let check = folder.run("check", &[]);
    let told = format!("DAMAGED log-00000002 at {at}, ");
    let line = check.out.lines().find(|l| l.starts_with(&told)).unwrap();
    assert!(check.code == 1 && line.ends_with(WRITTEN_OVER), "{check:?}");
    assert!(check.out.contains("of them 4 statements") && check.out.ends_with("NOT SOUND: 1 faults\n"), "{check:?}");
    let list = folder.run("list", &[]);
    assert!(list.out.contains("damaged: 0 statements, and 1 places in which nothing can be read"), "{list:?}");
    let export = folder.run("export", &[]);
    assert!(export.code == 1 && export.out.ends_with("\"damaged\":0,\"unreadable_places\":1}\n"), "{export:?}");
    let (all, left) = (read_export(&whole).unwrap().lines, read_export(&export.out).unwrap().lines);
    assert_eq!(left, all.into_iter().filter(|l| l.number != 4).collect::<Vec<_>>());

    // a fact
    let (folder, at) = written_over(&sound, "own-00000001", 2, SECRET);
    let check = folder.run("check", &[]);
    let told = format!("DAMAGED own-00000001 at {at}, ");
    assert!(check.out.lines().any(|l| l.starts_with(&told) && l.ends_with(WRITTEN_OVER)), "{check:?}");
    // and the value before it says that something newer is lost
    assert!(check.code == 1 && check.out.ends_with("NOT SOUND: 2 faults\n"), "{check:?}");
    let list = folder.run("list", &[]);
    let line = list.out.lines().find(|l| l.starts_with("  own-00000001")).unwrap();
    assert!(line.ends_with(" 0 values in it, and 1 places in which nothing can be read"), "{list:?}");
    assert_eq!(folder.run("export", &[]).out, whole);

    // the same bytes as zeros, which no store wrote
    let mut files = sound.files();
    let b = files.get_mut("log-00000002").unwrap();
    let at = head_before(b, find(b, &[0xFF; 300]), 1);
    let len = u32::from_le_bytes(b[at + 4..at + 8].try_into().unwrap()) as usize;
    b[at..at + len].fill(0);
    let check = Folder::of(&files).run("check", &[]);
    let told = format!(
        "DAMAGED log-00000002 at {at}, {len} bytes: no record, only zeros, and no store says that it wrote them: what was \
         here is lost\n"
    );
    assert!(check.code == 1 && check.out.contains(&told), "{check:?}");
}

/// Inside a commit it is none of its records, before a tidying and after it. Then only its head is left.
#[test]
fn a_place_that_was_written_over_inside_a_commit() {
    let folder = Folder::new();
    let store = open(&folder);
    let bytes = |n: u8| [n; 90];
    let texts = [bytes(1), bytes(2), bytes(3)];
    let puts = texts.iter().enumerate();
    let puts: Vec<_> = puts
        .map(|(i, bytes)| Put { statement: id(11 + i as u64), row: id(1 + i as u64), first_held: 1, bytes })
        .collect();
    store.put(&puts).unwrap();
    // so that the first segment is not the last one
    for n in 20..26 {
        put(&store, n, n, &[n as u8; 700]);
    }
    let sound = close(&folder, store);
    let (folder, at) = written_over(&sound, "log-00000001", 1, &texts[1]);
    let neighbours = "sound before it: statement 1, first held 1; behind it: statement 3, first held 1";
    let only_that = |folder: &Folder, name: &str, at: usize, len: usize| {
        let check = folder.run("check", &[]);
        let told =
            format!("DAMAGED {name} at {at}, {len} bytes: {WRITTEN_OVER}\n  {neighbours}\nNOT SOUND: 1 faults\n");
        assert!(check.code == 1 && check.out.ends_with(&told), "{told}: {check:?}");
        let export = folder.run("export", &[]);
        assert!(export.out.ends_with("\"damaged\":0,\"unreadable_places\":1}\n"), "{export:?}");
    };
    let b = folder.read("log-00000001");
    let len = |b: &[u8], at: usize| u32::from_le_bytes(b[at + 4..at + 8].try_into().unwrap()) as usize;
    assert!(len(&b, at) > 40);
    only_that(&folder, "log-00000001", at, len(&b, at));

    // Its head alone came to the disk, before what it was to write over: that is still there to be read by hand
    let mut files = folder.files();
    files.get_mut("log-00000001").unwrap()[at + 60] = 2;
    let check = Folder::of(&files).run("check", &[]);
    assert!(check.out.contains("no record can be read here. A store that reads this writes over it\n"), "{check:?}");

    // A count that is wrong is still seen. Where one is lost a commit may have less records than it says, never more; and
    // where nothing is lost, or that was before the commit, there are as many as it says, and none before them
    const COUNT: &str = "the end of a commit that had another number of records";
    let heads = |b: &[u8], kind: u8| {
        let all = (1024..b.len()).step_by(8).filter(|i| b[*i] == 0xCE && b[i + 1] == kind);
        all.collect::<Vec<_>>()
    };
    let (sound, hole) = (sound.files(), folder.files());
    let (first, second) = (heads(&sound["log-00000001"], 1)[0], at);
    let third = heads(&sound["log-00000001"], 1)[2];
    for (files, start, records, right) in [
        (&hole, first, 3, true),
        (&hole, first, 2, true),
        (&hole, first, 1, false),
        (&hole, third, 1, true),
        (&hole, third, 2, false),
        (&sound, first, 3, true),
        (&sound, first, 2, false),
        (&sound, first, 4, false),
        (&sound, second, 2, false),
    ] {
        let mut files = files.clone();
        let b = files.get_mut("log-00000001").unwrap();
        let end = heads(b, 7)[0];
        assert_eq!((b[end + 40..end + 44].to_vec(), b[end + 44]), ((first as u32).to_le_bytes().to_vec(), 3));
        b[end + 40..end + 44].copy_from_slice(&(start as u32).to_le_bytes());
        b[end + 44] = records;
        seal(b, 1, end);
        let check = Folder::of(&files).run("check", &[]);
        assert_eq!(!check.out.contains(COUNT), right, "{start} {records}: {check:?}");
    }

    // tidied, with a row erased so that there is something to gain
    let store = open(&folder);
    store.erase(&id(1)).unwrap();
    assert!(store.tidy(1).unwrap());
    let folder = close(&folder, store);
    let b = folder.read("log-00000001-b");
    let at = (1024..b.len()).step_by(8).find(|i| b[*i] == 0xCE && b[i + 1] == 8).unwrap();
    assert_eq!(len(&b, at), 40);
    only_that(&folder, "log-00000001-b", at, 40);
}

/// No file was left of a log that was lost. It was begun anew, and that is no damage any more, but it is said.
#[test]
fn a_log_that_was_lost_with_all_its_files() {
    let mut files = closed().files();
    files.retain(|name, _| !name.starts_with("log-") && name != "newest-log");
    let folder = Folder::of(&files);
    let (store, _) = open_saying(&folder, true);
    let folder = close(&folder, store);
    let note = "note: the log of statements was lost and begun anew, and no file was left of the lost one.";
    let check = folder.run("check", &[]);
    assert!(check.code == 0 && check.out.contains(note), "{check:?}");
    assert!(check.out.ends_with("what was checked is sound. But a log was lost before, see above\n"), "{check:?}");
    let (store, _) = open_saying(&folder, false);
    store.remove_aside(ceg_store::log::Which::Statements).unwrap();
    let check = close(&folder, store).run("check", &[]);
    assert!(check.code == 0 && !check.out.contains(note), "{check:?}");
}

/// Put a right checksum on the head of a record of statements. The salt of these stores is 7.
fn seal(b: &mut [u8], segment: u32, at: usize) {
    let head = u32::from_le_bytes(b[at + 8..at + 12].try_into().unwrap()) as usize;
    let mut crc = crc32fast::Hasher::new();
    crc.update(&7u64.to_le_bytes());
    crc.update(&segment.to_le_bytes());
    crc.update(&(at as u32).to_le_bytes());
    crc.update(&b[at..at + 20]);
    crc.update(&b[at + 40..at + head]);
    b[at + 20..at + 24].copy_from_slice(&crc.finalize().to_le_bytes());
}

/// An index that was made again after the log of facts was lost has taken the names along from the one before. That is no
/// damage, and the files of bytes that it still names are told apart from those that nothing names.
#[test]
fn names_that_were_taken_along() {
    let folder = closed();
    let stray = format!("bytes/09/{}", hex(&[9; 32]));
    folder.write(&stray, &[3; 11]);
    let piece = hex(&id(200));
    let mut files = folder.files();
    files.retain(|name, _| !name.contains("own"));
    // before the open: the index does not fit, and has the names
    let lost = Folder::of(&files);
    let list = lost.run("list", &["--pieces"]);
    assert!(list.out.contains("Keep it: if facts are lost the next open takes their names from it"), "{list:?}");
    files.insert("facts-indexed".into(), vec![]);
    let list = Folder::of(&files).run("list", &[]);
    assert!(list.out.contains("do not remove it, for the next open takes the names from it if it can"), "{list:?}");
    let (store, opening) = open_saying(&lost, true);
    assert!(opening.index_made_again, "{opening:?}");
    let after = close(&lost, store);

    let check = after.run("check", &[]);
    assert!(check.code == 0 && !check.out.contains("DAMAGED"), "{check:?}");
    // two facts of its own and the piece
    assert!(
        check.out.contains("  3 facts are lost in the log, and only this index still has their keys\n"),
        "{check:?}"
    );
    assert!(check.out.contains("note: 2 files of bytes, together 100011 bytes, that no record names"), "{check:?}");
    assert!(
        check.out.contains("\n  1 of them the index still names: they are pieces whose record is lost\n"),
        "{check:?}"
    );
    let list = after.run("list", &["--pieces"]);
    let line = |hash: &str| list.out.lines().find(|l| l.contains(hash)).unwrap();
    assert!(line(&piece).ends_with("a piece whose record is lost: the index still names it"), "{list:?}");
    assert!(line(&hex(&[9; 32])).ends_with(&hex(&[9; 32])), "{list:?}");
}

/// What an open found and mended is told by every open until the program has done something, and so by the tool. It is a fault, but
/// what a power cut leaves is none.
#[test]
fn what_an_open_found_is_told_after_it() {
    const TOLD: &str = "found by an open, see the note on not-told: ";
    // a store that is opened and dropped without a word, as if the process was killed
    let opened = |mut files: std::collections::BTreeMap<String, Vec<u8>>, name: &str, hurt: &dyn Fn(&mut Vec<u8>)| {
        hurt(files.get_mut(name).unwrap());
        let folder = Folder::of(&files);
        let (store, opening) = open_saying(&folder, false);
        drop(store);
        (Folder::of(&folder.files()), opening)
    };
    let sound = closed().files();
    let (folder, opening) = opened(sound.clone(), "newest-log", &|b| b.fill(0));
    assert_eq!(opening.damage.len(), 1, "{opening:?}");
    let check = folder.run("check", &[]);
    let line = format!("DAMAGED newest-log at 0: {TOLD}no sound note of the newest segment of this log");
    assert!(check.code == 1 && check.out.contains(&line), "{check:?}");
    assert!(check.out.ends_with("NOT SOUND: 1 faults\n"), "{check:?}");
    assert!(check.out.contains("newest segment of the log of statements: 4, as noted"), "it is mended: {check:?}");
    let note = "note: not-told holds what an open of this store found";
    let list = folder.run("list", &[]);
    assert!(list.code == 0 && list.out.contains(note) && list.out.contains("\n  damage: see check\n"), "{list:?}");
    assert!(!check.out.contains("  the index was of no use") && !check.out.contains(" of it cannot be read"));

    // what is still there is told once
    let files = folder.files();
    let mut both = files.clone();
    both.get_mut("newest-log").unwrap().fill(0);
    let check = Folder::of(&both).run("check", &[]);
    assert!(check.out.ends_with("NOT SOUND: 1 faults\n") && !check.out.contains(TOLD), "{check:?}");

    // the end of a write that was cut is no fault, and what is before it counts
    let mut torn = files.clone();
    torn.get_mut("not-told").unwrap().extend([7; 13]);
    let check = Folder::of(&torn).run("check", &[]);
    assert!(check.code == 1 && check.out.contains(&line), "{check:?}");
    assert!(check.out.contains("\n  13 bytes of it cannot be read"), "{check:?}");
    // an empty file says nothing, for a deleted one comes back so; and alone the file is no store
    torn.insert("not-told".into(), vec![]);
    let check = Folder::of(&torn).run("check", &[]);
    assert!(check.code == 0 && !check.out.contains("not-told"), "{check:?}");
    let alone = Folder::new();
    alone.write("not-told", &files["not-told"]);
    has_no_store(&alone, "only what an open found");

    // the program has done something: it knew
    let store = open(&folder);
    put(&store, 900, 90, b"more");
    put(&store, 901, 91, b"and more");
    let check = close(&folder, store).run("check", &[]);
    assert!(check.code == 0 && !check.out.contains("not-told"), "{check:?}");

    // an index that was made again is no fault of the store
    let (folder, opening) = opened(sound.clone(), "index", &|b| b[..8192].fill(0));
    assert!(opening.index_broke.is_some() && opening.damage.is_empty(), "{opening:?}");
    let check = folder.run("check", &[]);
    assert!(check.code == 0 && check.out.contains(note), "{check:?}");
    assert!(check.out.contains("\n  the index was of no use: the block at "), "{check:?}");
    // nor is an end that was never confirmed
    let mut open_one = {
        let folder = Folder::of(&sound);
        let store = open(&folder);
        put(&store, 902, 92, b"the last");
        drop(store);
        folder.files()
    };
    let last = open_one.keys().filter(|n| n.starts_with("log-0")).max().unwrap().clone();
    open_one.get_mut(&last).unwrap().extend([0xCE; 40]);
    let (folder, opening) = opened(open_one, &last, &|_| {});
    assert!(opening.cut == 40 && opening.damage.is_empty(), "{opening:?}");
    let check = folder.run("check", &[]);
    assert!(check.code == 0 && check.out.contains("\n  40 bytes that were never confirmed were cut off"), "{check:?}");
}

/// One loss is one fault, also if the open that found it wrote down another place of it than the log finds now: by the store's own word of
/// what is one loss. The end of a file is one, wherever it begins. Two losses stay two.
#[test]
fn one_loss_is_one_fault() {
    let mut sound = closed().files();
    sound.remove("index");
    let last = "log-00000003";
    let cut = |len: usize| {
        let mut files = sound.clone();
        files.get_mut(last).unwrap().truncate(len);
        files
    };
    let size = sound[last].len();
    let first = Folder::of(&cut(size - 100));
    let (store, opening) = open_saying(&first, false);
    drop(store);
    let is_end = |d: &ceg_store::log::Damage| d.kind == ceg_store::log::Harm::End && d.file == last;
    assert!(opening.damage.iter().any(is_end), "{opening:?}");
    let word = first.read("not-told");
    // the file has lost more since
    let check = |mut files: std::collections::BTreeMap<String, Vec<u8>>, with: bool| {
        if with {
            files.insert("not-told".into(), word.clone());
        }
        let check = Folder::of(&files).run("check", &[]);
        assert_eq!(check.code, 1, "{check:?}");
        check.out.lines().filter(|l| l.starts_with("DAMAGED")).map(str::to_owned).collect::<Vec<_>>()
    };
    let (without, with) = (check(cut(size - 300), false), check(cut(size - 300), true));
    assert!(!without.is_empty() && without.iter().all(|l| l.contains(last)), "{without:?}");
    assert_eq!(with, without);
    // another file has lost something: what the open found is there besides
    let mut files = sound.clone();
    files.get_mut("log-00000002").unwrap()[1024..1100].fill(0);
    let (without, with) = (check(files.clone(), false), check(files, true));
    assert_eq!(with.len(), without.len() + opening.damage.len(), "{with:?}");
}

/// The files of a folder.
type Files = std::collections::BTreeMap<String, Vec<u8>>;

/// A store that lost statements says so at every later open, and so does the tool: also where nothing in the files shows it any more.
#[test]
fn the_store_has_said_that_statements_were_lost() {
    const NOTE: &str = "note: this store has said that statements were lost: what is not there may have been\n";
    const LAST: &str = "what was checked is sound. But statements were lost before, see above\n";
    const BOTH: &str = "what was checked is sound. But statements and facts were lost before, see above\n";
    let sound = closed();
    let check = sound.run("check", &[]);
    assert!(check.code == 0 && !check.out.contains("statements were lost"), "{check:?}");
    // hurt, opened, tidied, with one more statement, and closed
    let made = |hurt: &dyn Fn(&mut Files)| {
        let mut files = sound.files();
        files.remove("index");
        hurt(&mut files);
        let folder = Folder::of(&files);
        let (store, opening) = open_saying(&folder, true);
        assert!(opening.statements_lost && !opening.damage.is_empty(), "{opening:?}");
        if !opening.aside.is_empty() {
            // somebody has judged that the log was lost, so nothing says it any more but this file
            store.remove_aside(ceg_store::log::Which::Statements).unwrap();
        }
        for n in (1..store.segments()).filter(|_| opening.aside.is_empty()) {
            store.tidy(n).unwrap();
        }
        put(&store, 900, 90, b"");
        let folder = close(&folder, store);
        let (store, opening) = open_saying(&Folder::of(&folder.files()), false);
        assert!(opening.statements_lost && opening.damage.is_empty(), "{opening:?}");
        drop(store);
        folder
    };
    let hole = made(&|files| files.get_mut("log-00000002").unwrap()[1024..1100].fill(0));
    let all = made(&|files| files.iter_mut().filter(|f| f.0.starts_with("log-0")).for_each(|f| f.1.fill(0)));
    // how far either log went is not known then, so both may have lost something
    let no_word = made(&|files| _ = files.remove("confirmed"));
    // the hole has a place that stays; of the other two nothing in the files shows it any more
    for (folder, code, last) in [(&hole, 1, "NOT SOUND: 1 faults\n"), (&all, 0, LAST), (&no_word, 0, BOTH)] {
        let check = folder.run("check", &[]);
        assert!(check.code == code && check.out.ends_with(last), "{check:?}");
        assert_eq!(check.out.contains("DAMAGED"), code == 1, "{check:?}");
        let export = folder.run("export", &[]);
        assert_eq!(export.err.matches(NOTE).count(), 1, "{export:?}");
        for said in [check, folder.run("list", &[]), folder.run("show", &["1"])] {
            assert_eq!(said.out.matches(NOTE).count(), 1, "{said:?}");
        }
    }
}

/// The same for a lost log of facts: what was in it is told by space and key, and no value.
#[test]
fn facts_that_are_set_aside() {
    let mut files = closed().files();
    let old: Vec<_> = files.keys().filter(|n| n.starts_with("own-0")).cloned().collect();
    assert!(old.len() > 1);
    for name in &old {
        files.get_mut(name).unwrap().fill(0);
    }
    let folder = Folder::of(&files);
    let (store, _) = open_saying(&folder, true);
    let mut files = close(&folder, store).files();
    // Their records are there again, but no header: the salt is known from the other log
    for name in &old {
        files.insert(name.clone(), closed().read(name));
        files.get_mut(name).unwrap()[..1024].fill(0);
    }
    let folder = Folder::of(&files);
    let list = folder.run("list", &[]);
    let told = format!("files of the log of own facts that was lost, set aside: {}\n  own-00000001  ", old.len());
    assert!(list.out.contains(&told), "{list:?}");
    let shown: String = old.iter().map(|name| folder.run("show", &["--aside", name]).out).collect();
    for line in [
        "fact in space 3, 13 bytes, whole, at ",
        "fact in space 3, deleted, at ",
        "fact in space 4, 300 bytes, whole, at ",
    ] {
        assert!(shown.contains(line), "{line}: {shown}");
    }
    assert!(shown.contains("61  \"a\"\n") && !shown.contains("private"), "{shown}");
    let check = folder.run("check", &[]);
    assert!(check.code == 0 && check.out.contains("note: the log of own facts was lost and begun anew. "), "{check:?}");
    // One with a whole header is taken for a segment that was tidied away and came back: the next open would remove it
    files.insert(old[0].clone(), closed().read(&old[0]));
    let list = Folder::of(&files).run("list", &[]);
    assert!(
        list.out.contains(&format!(
            "  remove {}: its log begins behind it. If somebody put it there, copy it first\n",
            old[0]
        )),
        "{list:?}"
    );
}

/// Both logs were lost, and the new ones have another salt. Then only the files that are set aside say the old one, and one
/// whole header among them is enough for all.
#[test]
fn set_aside_with_another_salt() {
    let mut files = closed().files();
    files.iter_mut().filter(|(name, _)| name.contains("-0")).for_each(|(_, b)| b.fill(0));
    let folder = Folder::of(&files);
    let (store, _) = open_salted(&folder, true, 9);
    let mut files = close(&folder, store).files();
    let shown = |files: &std::collections::BTreeMap<String, Vec<u8>>| {
        Folder::of(files).run("show", &["--aside", "log-00000002"])
    };
    files.insert("log-00000002".into(), closed().read("log-00000002"));
    files.get_mut("log-00000002").unwrap()[..1024].fill(0);
    let show = shown(&files);
    assert!(
        show.code == 1 && show.out.contains("\n0 records can be read, and 1 places"),
        "nobody knows the salt: {show:?}"
    );
    files.insert("log-00000003".into(), closed().read("log-00000003"));
    let show = shown(&files);
    assert!(show.code == 0 && show.out.contains("\n  statement 4, first held 1700000000104, "), "{show:?}");
}

/// The words of how far the logs are confirmed are all that is left. They say that there was a store, and that it is lost.
#[test]
fn only_the_words_are_left() {
    let mut files = closed().files();
    files.retain(|name, _| name == "confirmed" || name == "lock");
    let folder = Folder::of(&files);
    let opened = Store::open_folder(&Folder::of(&files).0, Rules, Settings::default()).map(drop);
    assert!(matches!(opened, Err(Error::Lost { .. })), "{opened:?}");
    let check = folder.run("check", &[]);
    assert!(check.code == 1 && check.out.contains("the log of statements is lost whole"), "{check:?}");
    assert!(check.out.contains("the log of own facts is lost whole"), "{check:?}");
    // with nothing in it there is no store
    files.insert("confirmed".into(), vec![]);
    has_no_store(&Folder::of(&files), "empty");
}

fn has_no_store(folder: &Folder, what: &str) {
    for (command, words) in
        [("check", &[][..]), ("list", &[]), ("list", &["--pieces"]), ("show", &["1"]), ("export", &[])]
    {
        let said = folder.run(command, words);
        let none = said.err == "ceg-store: not possible: there is no store in this folder\n";
        assert!(said.code == 2 && said.out.is_empty() && none, "{what}, {command}: {said:?}");
    }
}

/// What the wipe of the mover leaves of a store is none: the lock, empty folders, and what others put there. Nor is it one
/// again if a power cut brings the deleted files back, for they are empty then.
/// What is in the file `reserve` says nothing, and an erasure on a full disk cuts it shorter. So nothing about it is a fault
/// or needs recovery, and alone it is no store.
#[test]
fn what_is_kept_for_a_full_disk_is_never_a_fault() {
    const WHOLE: usize = 65536;
    let folder = closed();
    let sound = folder.run("check", &[]);
    let line = |n: usize, more: &str| format!("kept for erasures on a full disk: {n} of {WHOLE} bytes{more}\n");
    assert!(sound.code == 0 && sound.out.contains(&line(WHOLE, "")), "{sound:?}");
    let list = folder.run("list", &[]);
    let right = folder.files().remove("reserve").unwrap();
    assert_eq!(right.len(), WHOLE);
    for len in (0..=WHOLE).step_by(8192).chain([1, 511, WHOLE - 1, WHOLE + 1, 2 * WHOLE]) {
        for byte in [None, Some(0), Some(0xFF)] {
            let bytes: Vec<u8> = (0..len).map(|i| byte.unwrap_or(right[i % WHOLE])).collect();
            folder.write("reserve", &bytes);
            let more = if len < WHOLE {
                ". The store fills it before it takes anything new, and refuses that while the disk has no room"
            } else {
                ""
            };
            let expected = sound.out.replace(&line(WHOLE, ""), &line(len.min(WHOLE), more));
            let check = folder.run("check", &[]);
            assert_eq!((check.code, &check.out), (0, &expected), "{len} bytes of {byte:?}");
            assert_eq!(folder.run("list", &[]).out, list.out, "{len} bytes of {byte:?}");
        }
    }
    std::fs::remove_file(folder.0.join("reserve")).unwrap();
    let check = folder.run("check", &[]);
    assert!(
        check.code == 0
            && check.out.contains(&line(
                0,
                ". The store fills it before it takes anything new, and refuses that while the disk has no room"
            )),
        "{check:?}"
    );
    assert_eq!(folder.run("list", &[]).out, list.out);

    let alone = Folder::new();
    alone.write("reserve", &right);
    has_no_store(&alone, "only what is kept for a full disk");
}

#[test]
fn a_wiped_folder_has_no_store() {
    // one with nearly every kind of file, and one that lost both logs, with their files set aside
    let mut files = closed().files();
    files.iter_mut().filter(|(name, _)| name.contains("-0")).for_each(|(_, b)| b.fill(0));
    let lost = Folder::of(&files);
    let store = open_saying(&lost, true).0;
    let lost = close(&lost, store);
    assert!(lost.run("list", &[]).out.contains("set aside: "));
    for (what, folder) in [("whole", closed()), ("lost", lost)] {
        let before = folder.files();
        folder.write("a note", b"by hand");
        assert!(folder.run("check", &[]).code < 2);
        let wiped = ceg_store::files::mover::wipe_folder(&folder.0).unwrap();
        assert!(wiped.files + 1 >= before.len(), "{what}: {wiped:?}");
        let left: Vec<_> = folder.files().into_keys().collect();
        assert_eq!(left, ["a note", "lock"], "{what}");
        has_no_store(&folder, what);
        before.keys().filter(|name| *name != "lock").for_each(|name| folder.write(name, b""));
        has_no_store(&folder, &format!("{what}, and its files are back"));
    }
}
