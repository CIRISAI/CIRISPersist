//! Counts what the rooms of an SQLite store hold (CIRISPersist#1389, step 3). It prints numbers, and the names of families that are in the
//! Constitution's list; no id, no name of anybody, no text and no time. The rooms are called 1, 2, 3, the largest first.
//!
//! ```sh
//! cargo run --release --features sqlite --example count_rooms -- /path/to/store.db
//! cargo run --release --features sqlite --example count_rooms -- /path/to/A_COPY.db --this-is-a-copy
//! ```
//! **The first form writes nothing**: not the file, and no file beside it. It may run beside a node that uses the store; then SQLite leaves its
//! marks as a reader in the `-shm` file that is there, which holds nothing but such marks. It cannot say who is in a room: that is
//! concluded, not stored.
//!
//! **The second form also asks Persist for that, and writes into the file**: Persist opens it as a store and brings it to its own schema. So
//! it wants a copy that you delete afterwards: `sqlite3 store.db ".backup copy.db"`. It refuses a file with a write-ahead file beside it, for
//! that is a store in use. See `design/ceg-store/step3/COUNTING.md`.
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::ask::seats::{concluded_room, group_id32, person_keys};
use ciris_persist::federation::edition2::door::AdmittedRow;
use ciris_persist::federation::FederationDirectory;
use ciris_persist::store::sqlite::SqliteBackend;
use ciris_persist::store::Backend;
use ciris_verify_core::namespace_match::{family_id, prefix_of_family_id};
use rusqlite::{Connection, OpenFlags};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// So many rooms get a part of their own.
const LARGEST: usize = 20;
const DAY_MS: u64 = 86_400_000;

type Fault = Box<dyn std::error::Error>;
type Id = [u8; 32];

#[derive(Default)]
struct Room {
    families: BTreeMap<String, usize>,
    bytes: usize,
    membership_bytes: usize,
    membership_by_day: BTreeMap<u64, usize>,
    removals: usize,
    resignations: usize,
    named: BTreeSet<String>,
    writers: BTreeMap<String, usize>,
    reports: usize,
    reported: BTreeMap<Id, usize>,
    ballots: usize,
    takedowns: usize,
    founded: bool,
}

/// Who is in a room, as Persist concludes it.
struct Seated {
    members: usize,
    keys: usize,
}

/// The smallest, the middle and the largest are what is said of many.
fn spread(mut of: Vec<usize>) -> String {
    of.sort_unstable();
    match (of.get(of.len() / 2), of.last()) {
        (Some(m), Some(l)) => format!("median {m}, highest {l}"),
        _ => "none".into(),
    }
}

/// A family by its entry in the Constitution's list. What a row states beside that is somebody's text and is not said.
fn known(family: &str) -> String {
    prefix_of_family_id(family)
        .unwrap_or("(not in the list)")
        .into()
}

fn text<'a>(r: &'a AdmittedRow, member: &str) -> Option<&'a str> {
    r.payload.get_text(member)?.as_text()
}

/// The rooms a row states, by the bytes of their ids.
fn stated(r: &AdmittedRow) -> BTreeSet<Id> {
    ["community_id", "family_id", "group", "community", "room"]
        .into_iter()
        .filter_map(|m| group_id32(text(r, m)?))
        .collect()
}

/// Every row statement of the file, one for each row: `(row, bytes of all its statements)`.
fn each_row(c: &Connection, mut f: impl FnMut(AdmittedRow, usize)) -> Result<[usize; 3], Fault> {
    let mut st = c.prepare(
        "SELECT row_id, bytes, row_type IS NOT NULL FROM ceg_statements ORDER BY row_id",
    )?;
    let mut all = st.query([])?;
    let (mut statements, mut bytes, mut unread) = (0, 0, 0);
    let mut last: Option<(Vec<u8>, Vec<u8>, usize)> = None;
    let mut give = |one: Option<(Vec<u8>, Vec<u8>, usize)>| {
        if let Some((_, st, bytes)) = one {
            match decode_statement(&st) {
                Ok(r) => f(r, bytes),
                Err(_) => unread += 1,
            }
        }
    };
    while let Some(r) = all.next()? {
        let (row, st, is_row): (Vec<u8>, Vec<u8>, bool) = (r.get(0)?, r.get(1)?, r.get(2)?);
        statements += 1;
        bytes += st.len();
        if !is_row {
            continue;
        }
        match &mut last {
            Some(l) if l.0 == row => l.2 += st.len(),
            _ => {
                let n = st.len();
                give(last.replace((row, st, n)));
            }
        }
    }
    give(last);
    Ok([statements, bytes, unread])
}

/// The two names of each room: the digest of its founding row, and the id its rows state.
fn names_of_rooms(c: &Connection) -> Result<BTreeMap<Id, Id>, Fault> {
    let roster = family_id("group:roster");
    let mut out = BTreeMap::new();
    each_row(c, |r, _| {
        let head = r.names.iter().any(|n| n.role == "head");
        if r.family == roster && !head {
            if let Some(id) = text(&r, "group").and_then(group_id32) {
                out.insert(r.row_id.0, id);
            }
        }
    })?;
    Ok(out)
}

fn rooms_of(c: &Connection, out: &mut String) -> Result<Vec<(Id, Room)>, Fault> {
    let other = names_of_rooms(c)?;
    let [roster, membership, report, ballot, takedown] = [
        "group:roster",
        "membership:{stage}",
        "content_class:{class}",
        "ballot:moderation_action",
        "takedown_notice:{basis}",
    ]
    .map(family_id);
    let content = |f: &str| {
        let of = |p: &(&str, _)| family_id(p.0) == f;
        ciris_persist::federation::edition2::room_content::ROOM_CONTENT
            .iter()
            .any(of)
    };
    let mut rooms: BTreeMap<Id, Room> = BTreeMap::new();
    let mut families: BTreeMap<String, usize> = BTreeMap::new();
    let (mut rows, mut of_two) = (0usize, 0usize);
    let [statements, bytes, unread] = each_row(c, |r, bytes| {
        rows += 1;
        *families.entry(known(&r.family)).or_default() += 1;
        let of: BTreeSet<Id> = stated(&r)
            .into_iter()
            .map(|g| other.get(&g).copied().unwrap_or(g))
            .collect();
        of_two += usize::from(of.len() > 1);
        for id in of {
            let room = rooms.entry(id).or_default();
            *room.families.entry(known(&r.family)).or_default() += 1;
            room.bytes += bytes;
            if r.family == roster || r.family == membership {
                room.founded |= other.contains_key(&r.row_id.0);
                room.membership_bytes += bytes;
                *room
                    .membership_by_day
                    .entry(r.asserted_at_ms / DAY_MS)
                    .or_default() += 1;
                room.named.insert(r.sub.clone());
                let stage = text(&r, "dimension").and_then(|d| d.split(':').nth(1));
                room.removals += usize::from(stage == Some("removal"));
                room.resignations += usize::from(stage == Some("resignation"));
            }
            if content(&r.family) {
                let who = r.author.clone().unwrap_or_else(|| r.iss.clone());
                *room.writers.entry(who).or_default() += 1;
            }
            let reported = |d: &str| d.split(':').nth(1) == Some("reported");
            if r.family == report && text(&r, "dimension").is_some_and(reported) {
                // What it reports is among the rows it cites; one that cites two is said of both.
                room.reports += 1;
                for n in r.names.iter().filter(|n| n.role == "also:cites") {
                    *room.reported.entry(n.row.0).or_default() += 1;
                }
            }
            room.ballots += usize::from(r.family == ballot);
            room.takedowns += usize::from(r.family == takedown);
        }
    })?;
    let mut rooms: Vec<(Id, Room)> = rooms.into_iter().collect();
    rooms.sort_by_key(|(id, r)| (std::cmp::Reverse(r.families.values().sum::<usize>()), *id));
    let founded = rooms.iter().filter(|(_, r)| r.founded).count();
    writeln!(out, "THE STORE")?;
    writeln!(out, "statements {statements}, their bytes {bytes}, rows {rows}, rows that do not decode {unread}")?;
    writeln!(
        out,
        "rooms some row states {}, of these with the founding row held {founded}",
        rooms.len()
    )?;
    writeln!(out, "rows that state two rooms {of_two}")?;
    writeln!(out, "rows by family:")?;
    by_family(out, &families)?;
    Ok(rooms)
}

fn by_family(out: &mut String, families: &BTreeMap<String, usize>) -> std::fmt::Result {
    let mut f: Vec<_> = families.iter().collect();
    f.sort_by_key(|(name, n)| (std::cmp::Reverse(**n), (*name).clone()));
    f.iter()
        .try_for_each(|(name, n)| writeln!(out, "  {n} {name}"))
}

/// The numbers of one room that are said of every room, by name.
fn numbers(r: &Room, seated: Option<&Seated>) -> Vec<(&'static str, usize)> {
    let most = |m: &BTreeMap<Id, usize>| m.values().max().copied().unwrap_or(0);
    let mut out = vec![
        ("rows", r.families.values().sum()),
        ("bytes", r.bytes),
        ("bytes of membership rows", r.membership_bytes),
        ("membership rows", r.membership_by_day.values().sum()),
        (
            "most membership rows stated on one day",
            r.membership_by_day.values().max().copied().unwrap_or(0),
        ),
        ("keys its membership rows are about", r.named.len()),
        ("removals", r.removals),
        ("resignations", r.resignations),
        ("writers of content", r.writers.len()),
        (
            "content rows of the one who wrote most",
            r.writers.values().max().copied().unwrap_or(0),
        ),
        ("reports", r.reports),
        ("most reports on one item", most(&r.reported)),
        ("ballots on reports", r.ballots),
        ("takedowns", r.takedowns),
    ];
    if let Some(s) = seated {
        out.push(("members now", s.members));
        out.push(("keys of all members now", s.keys));
    }
    out
}

/// What Persist concludes of the rooms: who is in each, and of each person the rooms and the keys.
async fn conclude(
    path: &str,
    rooms: &[(Id, Room)],
    out: &mut String,
) -> Result<BTreeMap<Id, Seated>, Fault> {
    let store = SqliteBackend::open(path)
        .await
        .map_err(|_| "the copy does not open as a store")?;
    store
        .run_migrations()
        .await
        .map_err(|_| "the copy cannot be brought to this schema")?;
    let dir: &dyn FederationDirectory = &store;
    let mut seated = BTreeMap::new();
    let mut persons: BTreeMap<String, usize> = BTreeMap::new();
    let mut waits = 0;
    for (id, _) in rooms.iter().filter(|(_, r)| r.founded) {
        let Ok(r) = concluded_room(dir, id).await else {
            waits += 1;
            continue;
        };
        for p in r.roster() {
            *persons.entry(p.clone()).or_default() += 1;
        }
        let keys = r.keys_of().values().map(BTreeSet::len).sum();
        let members = r.roster().len();
        seated.insert(*id, Seated { members, keys });
    }
    let mut keys = Vec::new();
    for p in persons.keys() {
        if let Ok(k) = person_keys(dir, p).await {
            keys.push(k.len());
        }
    }
    writeln!(
        out,
        "\nPERSONS WHO SIT IN A ROOM\npersons {}",
        persons.len()
    )?;
    writeln!(
        out,
        "rooms of one person: {}",
        spread(persons.into_values().collect())
    )?;
    writeln!(out, "keys (devices) of one person: {}", spread(keys))?;
    writeln!(
        out,
        "rooms that cannot be concluded here (they wait for a row, or are damaged): {waits}"
    )?;
    Ok(seated)
}

/// Whether something is in the write-ahead file: a store in use, or one that was not closed.
fn has_wal(path: &str) -> std::io::Result<bool> {
    match std::fs::metadata(format!("{path}-wal")) {
        Ok(m) => Ok(m.len() > 0),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// The file, read-only. `alone`: no write-ahead file is there, so SQLite is told that nobody writes; else it would make one, and a
/// `-shm` file, and leave both.
fn open(path: &str, alone: bool) -> Result<Connection, Fault> {
    let mut name = String::from("file:");
    let full = std::path::absolute(path)?
        .to_string_lossy()
        .replace('\\', "/");
    if !full.starts_with('/') {
        name.push('/');
    }
    for c in full.chars() {
        match c {
            '%' => name.push_str("%25"),
            '?' => name.push_str("%3f"),
            '#' => name.push_str("%23"),
            c => name.push(c),
        }
    }
    name.push_str(if alone {
        "?mode=ro&immutable=1"
    } else {
        "?mode=ro"
    });
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let c = Connection::open_with_flags(name, flags)?;
    c.execute_batch(
        "PRAGMA busy_timeout = 5000; PRAGMA query_only = ON; PRAGMA temp_store = MEMORY;",
    )?;
    Ok(c)
}

/// The counts of the store at `path`. Where `copy` is said, it is also opened as a store.
pub async fn count(path: &str, copy: bool) -> Result<String, Fault> {
    if !std::path::Path::new(path).is_file() {
        return Err("there is no such file".into());
    }
    if copy && has_wal(path)? {
        return Err(
            "this store is in use or was not closed: make a copy with sqlite3's .backup".into(),
        );
    }
    let mut out = String::new();
    let mut rooms = None;
    if !has_wal(path)? {
        let seen = rooms_of(&open(path, true)?, &mut out);
        // A node that began to write meanwhile: what was read may be torn.
        if !has_wal(path)? {
            rooms = Some(seen?);
        }
    }
    let rooms = match rooms {
        Some(r) => r,
        None => {
            out.clear();
            rooms_of(&open(path, false)?, &mut out)?
        }
    };
    let seated = if copy {
        conclude(path, &rooms, &mut out).await?
    } else {
        writeln!(
            out,
            "\nWho is in a room is not said: that needs a copy (--this-is-a-copy)."
        )?;
        BTreeMap::new()
    };
    for (n, (id, r)) in rooms.iter().take(LARGEST).enumerate() {
        writeln!(out, "\nROOM {}", n + 1)?;
        for (name, n) in numbers(r, seated.get(id)) {
            writeln!(out, "{name}: {n}")?;
        }
        writeln!(out, "rows by family:")?;
        by_family(&mut out, &r.families)?;
    }
    let mut rest: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (id, r) in rooms.iter().skip(LARGEST) {
        for (name, n) in numbers(r, seated.get(id)) {
            rest.entry(name).or_default().push(n);
        }
    }
    writeln!(
        out,
        "\nTHE {} OTHER ROOMS",
        rooms.len().saturating_sub(LARGEST)
    )?;
    for (name, of) in rest {
        writeln!(out, "{name}: {}", spread(of))?;
    }
    Ok(out)
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let copy = args.iter().any(|a| a == "--this-is-a-copy");
    let paths: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    let [path] = paths[..] else {
        eprintln!("count_rooms <store.db> [--this-is-a-copy]");
        return std::process::ExitCode::FAILURE;
    };
    match count(path, copy).await {
        Ok(said) => {
            print!("{said}");
            std::process::ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("{why}");
            std::process::ExitCode::FAILURE
        }
    }
}
