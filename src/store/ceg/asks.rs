//! **What a reading asks this store, noted for whoever keeps the reading** (`crate::ask::touches`, CIRISPersist#1389).
//!
//! A kept reading of a room or a person is given out until a change touches what it asked. SQLite notes that at its one door for reads, and
//! this store does at its own ([`super::CegBackend::store`]): a question that nobody describes makes the reading good for this state of the
//! store alone. So who forgets one costs a reading, and gives no wrong answer.
//!
//! The tables are SQLite's, function by function. A test reads its source and compares.
use crate::ask::rows::note;

/// They say themselves what they ask, for only they know the row, the key or the family.
const DESCRIBED: [&str; 11] = [
    "edition2_first_held_each",
    "edition2_first_held_us",
    "edition2_row_heads",
    "edition2_rows_at_address",
    "edition2_rows_authored_in_family",
    "edition2_rows_naming",
    "edition2_rows_of_family",
    "edition2_rows_where",
    "edition2_statements_about",
    "edition2_subs_of_family",
    "edition2_voices",
];

/// Nothing that a reading rests on: the state itself, what is written down behind an answer, and what changes only together with something that
/// ends every kept reading. An object that comes or goes has no head. A stub is written of a row that goes, under the same lock and before it.
const NOTHING: [&str; 7] = [
    "edition2_changed_since",
    "edition2_generation",
    "edition2_objects",
    "edition2_rows_behind",
    "note_voice_proofs",
    "purge_row_stub",
    "voice_proofs",
];

/// A fact beside the rows: no change of a row tells that it changed, so a reading that asked for one is not kept.
const FACTS: [&str; 23] = [
    "blob_first_seen_ms",
    "blob_head",
    "blob_received_under",
    "chunk_manifest",
    "dag_manifests_of_chunk",
    "dag_streams_naming",
    "disclosure_seal_of",
    "disclosure_seal_rows_at",
    "get_blob",
    "has_blob",
    "held_blob_is_a_disclosure",
    "holds_blob",
    "latest_stream_sth",
    "purge_execution",
    "purge_tombstone_notices",
    "purge_tombstoned",
    "purge_tombstones_of",
    "stream_chunk_at",
    "stream_chunks",
    "stream_manifests",
    "stream_positions_of_chunk",
    "stream_producer",
    "streams_of_manifest",
];

/// `function` is about to ask the store.
pub(super) fn is_asked(function: &str) {
    if FACTS.contains(&function) {
        note(|n| n.facts = true);
    } else if !DESCRIBED.contains(&function) && !NOTHING.contains(&function) {
        note(|n| n.wide = true);
    }
}

#[cfg(test)]
mod tests {
    use super::{DESCRIBED, FACTS, NOTHING};
    use std::collections::BTreeSet;

    /// The functions of this text, each with its body.
    fn functions(text: &str) -> Vec<(&str, &str)> {
        let begins = |l: &str| {
            let l = l.strip_prefix("    ")?;
            let l = l.strip_prefix("pub(crate) ").unwrap_or(l);
            let l = l.strip_prefix("pub ").unwrap_or(l);
            let name = l.strip_prefix("async fn ")?;
            Some(
                name.split(|c: char| !c.is_alphanumeric() && c != '_')
                    .next()?
                    .len(),
            )
        };
        let mut out = vec![];
        let (mut at, mut rest) = (0, text);
        while let Some(end) = rest.find('\n') {
            let line = &rest[..end];
            if let Some(len) = begins(line) {
                let name = line.find("async fn ").expect("it is one") + "async fn ".len();
                let body = &text[at..];
                let body = &body[..body.find("\n    }\n").expect("it ends")];
                out.push((&line[name..name + len], body));
            }
            at += end + 1;
            rest = &text[at..];
        }
        out
    }

    /// SQLite's word for each of its functions that does not go through its plain doors.
    fn of_sqlite() -> [BTreeSet<&'static str>; 3] {
        let (mut described, mut nothing, mut facts) =
            (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        let doors = [
            "read",
            "read_asked",
            "read_fact",
            "read_within",
            "read_measured",
            "write",
            "write_beside",
        ];
        for (name, body) in functions(include_str!("../sqlite.rs")) {
            if doors.contains(&name) {
                continue;
            }
            if body.contains(".read_fact(") || body.contains("n.facts = true") {
                facts.insert(name);
            } else if ["note_", "asks, ", "n.ids"]
                .iter()
                .any(|w| body.contains(w))
                && (body.contains("rows::note") || body.contains(".read_asked(asks"))
            {
                described.insert(name);
            } else if body.contains(".read_asked(") || body.contains(".write_beside(") {
                nothing.insert(name);
            }
        }
        [described, nothing, facts]
    }

    /// **What SQLite says of a function holds here too**, both ways: one that is a fact there and not here would let a kept reading go on over it.
    #[test]
    fn what_is_asked_is_noted_as_sqlite_does() {
        let of = |table: &[&'static str]| table.iter().copied().collect::<BTreeSet<_>>();
        let here = [of(&DESCRIBED), of(&NOTHING), of(&FACTS)];
        assert_eq!(here, of_sqlite());
        assert!(here.iter().all(|t| t.len() > 5));
    }

    /// **Run on both stores: the same call notes the same**, and each function of the tables is called.
    #[tokio::test]
    async fn the_same_call_notes_the_same_on_sqlite() {
        use crate::ask::rows::noting;
        use crate::federation::blob_admit::BlobFloorStore as _;
        use crate::federation::edition2::index_reads::RowSelector;
        use crate::federation::edition2::names::RowId;
        use crate::federation::{BlobStorage as _, FederationDirectory as _};
        use crate::store::{sqlite::SqliteBackend, Backend as _};

        let sqlite = SqliteBackend::open_in_memory().await.unwrap();
        sqlite.run_migrations().await.unwrap();
        let ceg = super::super::CegBackend::open_in_memory().await.unwrap();
        let (row, sha, hex) = (RowId([3; 32]), [4; 32], hex::encode([5; 32]));
        let state = sqlite.edition2_generation().await.unwrap().unwrap();
        let mut called = BTreeSet::new();
        macro_rules! both {
            ($($name:ident($($arg:expr),*);)*) => {$(
                let there = noting(sqlite.$name($($arg),*)).await.1;
                let here = noting(ceg.$name($($arg),*)).await.1;
                assert_eq!(here, there, stringify!($name));
                called.insert(stringify!($name));
            )*};
        }
        both! {
            edition2_first_held_each(&row);
            edition2_first_held_us(&row);
            edition2_row_heads(&[row, RowId([6; 32])]);
            edition2_rows_at_address("ownership:.relation:.target_kind:.version", "a");
            edition2_rows_at_address("chat:.", "a");
            edition2_rows_authored_in_family("chat:.", "k");
            edition2_rows_naming(&row, "target");
            edition2_rows_of_family("chat:.");
            edition2_statements_about("chat:.", "s");
            edition2_subs_of_family("chat:.", None, 5);
            edition2_voices(&row);
            edition2_changed_since(&state);
            edition2_generation();
            edition2_objects("ceg-genesis-bundle/2");
            edition2_rows_behind(&[row], 9);
            note_voice_proofs(&[sha], "r");
            purge_row_stub(&hex);
            voice_proofs("r");
            blob_first_seen_ms(&sha);
            blob_head(&sha);
            blob_received_under(&sha);
            chunk_manifest(&sha);
            dag_manifests_of_chunk(&sha);
            dag_streams_naming(&sha);
            disclosure_seal_of(&sha);
            disclosure_seal_rows_at(&sha);
            get_blob(&sha);
            has_blob(&sha);
            held_blob_is_a_disclosure(&sha);
            holds_blob(&sha);
            latest_stream_sth("s");
            purge_execution(&hex);
            purge_tombstone_notices("attestation", &hex);
            purge_tombstoned("attestation", &hex);
            purge_tombstones_of(&hex);
            stream_chunk_at("s", 0);
            stream_chunks("s");
            stream_manifests("s");
            stream_positions_of_chunk(&sha);
            stream_producer("s");
            streams_of_manifest(&sha);
            // nobody describes this one
            edition2_rows_of_key("k", None, 5);
        }
        let family = "key:record".to_owned();
        for selector in [
            RowSelector::Past(vec![row]),
            RowSelector::Over(vec![row]),
            RowSelector::OverIn(vec![row], vec![family]),
            RowSelector::Naming(row),
            RowSelector::Targeting,
            RowSelector::TargetedByRecord(row),
            RowSelector::Sub("s".into()),
            RowSelector::Signer("k".into()),
            RowSelector::LaneRows("k".into()),
            RowSelector::OccurrenceKey("k".into()),
            RowSelector::RoomRoster([7; 32]),
        ] {
            both! { edition2_rows_where(&selector); }
        }
        let all = DESCRIBED.iter().chain(&NOTHING).chain(&FACTS);
        let missed: Vec<_> = all.filter(|f| !called.contains(**f)).collect();
        assert!(missed.is_empty(), "not called: {missed:?}");
    }

    /// Those that say it themselves do.
    #[test]
    fn who_describes_what_it_asks_does_it() {
        let functions = functions(include_str!("rows.rs"));
        for name in DESCRIBED {
            let body = functions.iter().find(|(n, _)| *n == name).map(|f| f.1);
            let body = body.unwrap_or_else(|| panic!("{name} is not in rows.rs"));
            assert!(body.contains("note"), "{name} does not say what it asks");
        }
        for name in NOTHING.iter().chain(&FACTS) {
            if let Some((_, body)) = functions.iter().find(|(n, _)| n == name) {
                assert!(!body.contains("rows::note"), "{name} says it twice");
            }
        }
    }
}
