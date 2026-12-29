//! **The state "records lost".** In SQLite one file holds everything, and a lost record there is a broken database. Here
//! the statements can stay while this device's own facts are lost, and then "there is no such fact" may be a lie. Where
//! that lie does harm (a row without a fold record counts as concluded, a blob without a tombstone as not taken down),
//! it must not be told unseen.
//!
//! - The store says at each open whether its log of facts lost records whose keys nobody knows, and once it is so it
//!   stays so. That, and nothing else, is this state. A fact whose **value** is damaged is not: its key is known, and
//!   reading it says "damaged" for that key alone.
//! - Whoever looked for a fact, found none, and would do harm with "none", asks [`Absence::is_sure`] with the name of the
//!   read. A list that is not empty can lack something too: there it is asked for every answer.
//! - What a read does in this state is in one table, [`READS`], and nowhere else.
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use super::BackendError;

/// What a read does that found nothing, in a store that lost facts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InState {
    /// An error that names the loss and the read.
    Stop,
    /// The answer "none", and it is counted.
    #[allow(dead_code)] // no line says it yet; the tests do
    GoOn,
}
use InState::Stop;

/// **Each read that asks, and what it does.** A read that is not here stops, and a test says that it is missing.
/// What each costs and risks is in `STEP2.md`, "Records lost". `Stop` everywhere is the lead's choice until the owner answers.
const READS: &[(&str, InState)] = &[
    ("agent_record_feed", Stop),
    ("agent_record_noted", Stop),
    ("agent_record_origin", Stop),
    ("agent_record_readers", Stop),
    ("agent_record_versions", Stop),
    ("agent_record_view", Stop),
    ("agent_record_writers", Stop),
    ("agent_records_forgotten_beside", Stop),
    ("agent_records_noted", Stop),
    ("agent_records_to_grant", Stop),
    ("blob_received_under", Stop),
    ("a chunk removed that a held file may still need", Stop),
    ("content sealed for the lost key pair", Stop),
    ("dag_manifests_of_chunk", Stop),
    ("dial_hints_for", Stop),
    ("fold_held", Stop),
    ("fold_held_page", Stop),
    ("fold_slot_held", Stop),
    ("fold_state", Stop),
    ("get_active_halt", Stop),
    ("graph delete_node", Stop),
    ("graph get_edges_for_node", Stop),
    ("graph get_node", Stop),
    ("get_halt_latch", Stop),
    ("has_blob", Stop),
    ("list_dial_hints", Stop),
    ("list_purge_executions_since", Stop),
    ("lookup_public_key", Stop),
    ("purge_drop_tombstoned_row", Stop),
    ("purge_execution", Stop),
    ("purge_row_stub", Stop),
    ("purge_tombstone_notices", Stop),
    ("purge_tombstoned", Stop),
    ("purge_tombstones_of", Stop),
    ("removal_acks_among", Stop),
    ("remove_dial_hints", Stop),
    ("revocations_for_subject", Stop),
    ("stream_positions_of_chunk", Stop),
    ("the content KEM identity", Stop),
    ("the content master", Stop),
    ("the takedowns of a blob", Stop),
];

/// Whether "there is no such fact" can be believed. It is decided at the open and does not change while the store is
/// open.
#[derive(Clone, Debug, Default)]
pub(crate) struct Absence(Arc<State>);

#[derive(Debug, Default)]
struct State {
    lost: bool,
    /// How often a read said "none" and could not be sure.
    unsure: AtomicU64,
    /// For tests: the reads that go on, whatever the table says.
    #[cfg(feature = "ceg-under-test")]
    go_on: std::sync::Mutex<std::collections::BTreeSet<String>>,
}

impl Absence {
    /// `lost`: what the store said at the open.
    pub(super) fn new(lost: bool) -> Self {
        if lost {
            tracing::error!(
                "ceg: records lost: this store does not know any more what it does not hold"
            );
        }
        Self(Arc::new(State {
            lost,
            ..State::default()
        }))
    }

    /// Go on if a fact that `read` did not find is really not there, or if the table lets this read go on without
    /// that. Call it for a read that found one too, if its answer is a list.
    ///
    /// # Errors
    /// Facts were lost, and it may have been one of them. The error is the type's `Backend`, which no caller reads as
    /// "none".
    pub(crate) fn is_sure<E: BackendError>(&self, read: &str) -> Result<(), E> {
        if !self.0.lost {
            return Ok(());
        }
        if self.does(read) == InState::GoOn {
            let n = self.0.unsure.fetch_add(1, Ordering::Relaxed) + 1;
            // some reads are asked for every offered row
            if n.is_power_of_two() {
                tracing::warn!(
                    read,
                    n,
                    "ceg: records lost: \"none\" is answered, and it may be wrong"
                );
            }
            return Ok(());
        }
        Err(E::backend(format!(
            "ceg: {read}: records lost: this store has lost facts, and nobody knows which, so it cannot say \
             that there is none"
        )))
    }

    fn does(&self, read: &str) -> InState {
        #[cfg(feature = "ceg-under-test")]
        if self.went_on().contains(read) {
            return InState::GoOn;
        }
        READS
            .iter()
            .find(|(name, _)| *name == read)
            .map_or(Stop, |(_, does)| *does)
    }

    /// The same without an error and without a count, for who can only leave something undone.
    pub(super) fn sure(&self) -> bool {
        !self.0.lost
    }

    /// How often since the open a read said "none" and could not be sure.
    pub(super) fn unsure(&self) -> u64 {
        self.0.unsure.load(Ordering::Relaxed)
    }

    #[cfg(feature = "ceg-under-test")]
    fn went_on(&self) -> std::sync::MutexGuard<'_, std::collections::BTreeSet<String>> {
        self.0
            .go_on
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// This read goes on from now on, as if its line in the table said so.
    #[cfg(feature = "ceg-under-test")]
    pub(super) fn let_go_on(&self, read: &str) {
        self.went_on().insert(read.to_owned());
    }
}

/// For tests: from the next open on, the store in `folder` says that it lost facts.
///
/// # Errors
/// The file cannot be written.
#[cfg(any(test, feature = "ceg-under-test"))]
pub(super) fn say(folder: &std::path::Path) -> std::io::Result<()> {
    // the store's own file for this. A test sees that an open reads it
    std::fs::write(folder.join("facts-lost"), b"")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// The table has a line for each read that asks, and none for a read that does not.
    #[test]
    fn the_table_has_every_read_that_asks() {
        let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/store/ceg");
        let mut folders = vec![folder];
        let mut asks = BTreeSet::new();
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    folders.push(path);
                    continue;
                }
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                if name == "lost.rs" || name.ends_with("tests.rs") {
                    continue;
                }
                let text = std::fs::read_to_string(&path).unwrap();
                // a comment asks nothing
                let code = text.lines().filter(|l| !l.trim_start().starts_with("//"));
                let code: String = code.flat_map(|l| [l.trim(), " "]).collect();
                for call in code.split(".is_sure").skip(1) {
                    let read = call.split('"').nth(1);
                    asks.insert(read.expect("the name of the read, as text").to_owned());
                }
            }
        }
        let table: BTreeSet<String> = READS.iter().map(|(n, _)| (*n).to_owned()).collect();
        assert_eq!(table.len(), READS.len(), "a read is there twice");
        assert_eq!(asks, table);
    }

    #[test]
    fn what_a_read_does() {
        type Said = Result<(), crate::store::Error>;
        let whole = Absence::new(false);
        let answer: Said = whole.is_sure("has_blob");
        assert!(answer.is_ok() && whole.sure() && whole.unsure() == 0);

        let lost = Absence::new(true);
        for read in ["has_blob", "a read without a line"] {
            let answer: Said = lost.is_sure(read);
            let said = answer.expect_err("it stops").to_string();
            assert!(
                said.contains("records lost") && said.contains(read),
                "{said}"
            );
        }
        assert!(!lost.sure() && lost.unsure() == 0);
        #[cfg(feature = "ceg-under-test")]
        {
            lost.let_go_on("has_blob");
            let answer: Said = lost.clone().is_sure("has_blob");
            assert!(answer.is_ok(), "it goes on");
            assert_eq!(
                lost.unsure(),
                1,
                "and it is counted, once for all that share it"
            );
        }
    }
}
