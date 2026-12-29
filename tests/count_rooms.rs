//! What `examples/count_rooms.rs` prints of a made store: the right numbers, and nothing that says who, where or what. SQLite.
#![cfg(feature = "sqlite")]

#[path = "common/big_stack.rs"]
mod big_stack;
#[allow(dead_code)]
#[path = "../examples/count_rooms.rs"]
mod count_rooms;
#[allow(unused_macros)]
#[path = "common/unread_world.rs"]
mod world;

use ciris_persist::ask::moderation::{content_class_flag, Flag};
use ciris_persist::ask::produce::*;
use ciris_persist::federation::edition2::names::RowId;
use ciris_verify_core::cde::Value;
use std::collections::BTreeMap;
use world::*;

/// A word in every message.
const WORD: &str = "SOMEBODYS-WORDS";

/// A store in a file with one room of three: five messages of one member and two of another, two
/// reports on one message, a removal in one voice, a duty seat under the room's other name.
async fn made(path: &str) -> World {
    let w = world::world("sqlite::memory:").await;
    let mut first = None;
    for (n, by) in [&w.rb, &w.rb, &w.rb, &w.rb, &w.rb, &w.rc, &w.rc]
        .iter()
        .enumerate()
    {
        let body = Value::Map(vec![(t("text"), t(&format!("{WORD} {n}")))]);
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &w.group,
            head: &w.head.0,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: 2_000 + n as u64,
        };
        let d = content_row(&by.pen, "chat:message:v1", &body, &facts).expect("a message");
        let id = w.put(&sign(by, &d.draft).await, "a message").await;
        first.get_or_insert(id);
    }
    let item = first.expect("a message");
    for (by, at) in [(&w.ra, 3_000), (&w.rc, 3_001)] {
        let flag = Flag {
            item: &item.0,
            after: &[],
            author: &w.rb.pen.iss,
            class: "reported",
        };
        let d = content_class_flag(&by.pen, &w.act(at), &flag).expect("a report");
        w.put(&sign(by, &d).await, "a report").await;
    }
    let change = Change {
        kind: GroupKind::Community,
        group: &w.group,
        member: &w.rc.pen.iss,
        head: &w.head.0,
        further_heads: &[],
        effective_at_ms: 4_000,
        asserted_at_ms: 4_000,
        voice: RoomVoice::Public,
        voice_entries: VoiceEntries::NoneCited,
    };
    let gone = counted_removal(&w.ra.pen, &change, 4_000, &[], None).expect("a removal");
    w.put(&sign(&w.ra, &gone).await, "a removal").await;
    let other = ciris_persist::ask::seats::group_text(&w.head.0);
    let duty = DutyConferral {
        voice_entries: VoiceEntries::NoneCited,
        delegate: &w.rb.pen.iss,
        duty: "moderate",
        valid_until_ms: None,
        room: &w.group,
        head: &w.head.0,
        asserted_at_ms: T0,
    };
    let duty = duty_conferral(&w.rb.pen, &duty).expect("a duty");
    let family = ciris_persist::federation::edition2::emit::DELEGATES_TO_FAMILY;
    let duty = redraft(
        &w.rb.pen,
        &duty,
        &w.rb.pen.iss,
        "delegates_to",
        family,
        |m| {
            set_member(m, "community_id", t(&other));
        },
    );
    w.put(&sign(&w.rb, &duty).await, "a duty under the other name")
        .await;
    // The same statements in a file.
    let file = person(&format!("sqlite:///{path}")).await.engine;
    let dir = w.engine().federation_directory();
    for s in dir
        .edition2_statements_since(None, 1_000)
        .await
        .expect("the statements")
    {
        file.put_edition2_statement(&s.bytes, None)
            .await
            .expect("kept");
    }
    w
}

/// Everything into the one file, as a node that stops leaves it.
fn close(path: &str) {
    let c = rusqlite::Connection::open(path).expect("open");
    c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
        .expect("closed");
}

/// The store with something in its write-ahead file, as beside a node.
fn in_use(path: &str) -> rusqlite::Connection {
    let c = rusqlite::Connection::open(path).expect("open");
    c.execute_batch(
        "PRAGMA wal_autocheckpoint = 0; CREATE TABLE of_the_test (x); DROP TABLE of_the_test",
    )
    .expect("written");
    c
}

#[test]
fn the_counts_are_right_and_say_nothing_else() {
    big_stack::big(|| async {
        let home = tempfile::tempdir().expect("a folder");
        let path = home.path().join("store.db").display().to_string();
        let w = made(&path).await;
        let folder = || -> BTreeMap<_, _> {
            let all = std::fs::read_dir(home.path()).expect("the folder");
            let all = all.map(|f| f.expect("a file").path());
            all.map(|f| (f.clone(), std::fs::read(f).expect("a file")))
                .collect()
        };
        // Closed, the store is one file. It is that and nothing more after the look.
        close(&path);
        for beside in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{beside}"));
        }
        let before = folder();
        let short = count_rooms::count(&path, None).await.expect("the counts");
        assert!(before == folder(), "nothing is written, no file is made");
        assert_eq!(before.len(), 1);
        // In use: the same numbers, and no file changes but SQLite's marks of its readers.
        let node = in_use(&path);
        let marks = |mut f: BTreeMap<std::path::PathBuf, Vec<u8>>| {
            f.retain(|p, _| !p.display().to_string().ends_with("-shm"));
            f
        };
        let before = folder();
        assert_eq!(before.len(), 3, "a write-ahead file is there");
        let beside = count_rooms::count(&path, None).await.expect("the counts");
        assert!(
            marks(before.clone()) == marks(folder()),
            "nothing is written"
        );
        assert_eq!(short, beside);
        // Who sits in a room is asked of a copy, beside the node: the store stays as it is, and
        // the copy is gone.
        let elsewhere = tempfile::tempdir().expect("a folder");
        let to = elsewhere.path().join("copy").display().to_string();
        let long = count_rooms::count(&path, Some(&to))
            .await
            .expect("the counts");
        assert!(
            marks(before.clone()) == marks(folder()),
            "nothing is written"
        );
        assert!(!std::path::Path::new(&to).exists(), "the copy is deleted");
        assert!(!short.contains("members now"), "that needs a copy");
        // A folder that is there is not used, whatever is in it: it could be the node's.
        let home_of_the_node = home.path().display().to_string();
        let refused = count_rooms::count(&path, Some(&home_of_the_node)).await;
        assert!(refused.is_err() && std::path::Path::new(&path).exists());
        // What is no store is copied and does not open: that copy goes too.
        let no_store = elsewhere.path().join("other.db").display().to_string();
        rusqlite::Connection::open(&no_store)
            .and_then(|c| c.execute_batch("CREATE TABLE ceg_statements (row_id, bytes, row_type)"))
            .expect("a file of something else");
        assert!(count_rooms::count(&no_store, Some(&to)).await.is_err());
        assert!(!std::path::Path::new(&to).exists(), "also after an error");
        drop(node);
        println!("{long}");
        for line in [
            "ROOM 1",
            "7 chat:*",
            "writers of content: 2",
            "content rows of the one who wrote most: 5",
            "reports: 2",
            "most reports on one item: 2",
            "membership rows: 2",
            "removals: 1",
            "resignations: 0",
            "1 self:delegates_to",
        ] {
            for said in [&short, &long] {
                assert!(said.lines().any(|l| l.trim() == line), "{line}\n{said}");
            }
        }
        for line in ["members now: 3", "persons 3", "keys of all members now: 3"] {
            assert!(long.lines().any(|l| l.trim() == line), "{line}\n{long}");
        }
        // Nothing of a row but numbers and the families of the list.
        let ids = [&w.ra, &w.rb, &w.rc, &w.x].map(|p| p.pen.iss.clone());
        let mut secrets = vec![WORD.to_owned(), w.group.clone(), w.head.hex()];
        secrets.extend(ids);
        secrets.push(RowId::of_statement(&w.founding_st).expect("id").hex());
        for s in secrets {
            assert!(!long.contains(&s) && !short.contains(&s), "{s}");
        }
        let plain = |c: char| c.is_ascii_lowercase() || " ,:()-*{}_|.".contains(c);
        for l in long.lines().filter(|l| *l != l.to_uppercase()) {
            let l: String = l.chars().filter(|c| !c.is_ascii_digit()).collect();
            let l = l.replacen('P', "p", 1);
            assert!(l.chars().all(plain), "{l}");
        }
        assert!(long.split_whitespace().all(|w| w.len() < 60), "{long}");
    });
}
