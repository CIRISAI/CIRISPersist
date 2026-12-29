//! **Which of this device's own facts changed**, for an answer that rests on one (CIRISPersist#1389, step 3's `ROOMS.md`, 4.4). An answer
//! that asked for a fact, by its kind and key, may be another once that fact is in this list.
//!
//! The statements are not here: [`super::held`] has the list of the rows that changed. Here is only what no row says: a blob comes, an
//! erasure is finished, a stream gets a head.
//!
//! - **It is made in one place, by the space that is written** ([`super::noted::Noted::change`]). Nobody who writes a fact has to say so, and
//!   none can forget it. [`TABLE`] has **every** space: what it tells of, or why it tells of nothing. A space without a line fails the
//!   build of the tests; in a build without them its changes make the list say that it cannot tell.
//! - **It says too much and never too little.** An entry too many costs a question more. One too few would let an old answer stand.
//! - **It is in memory only**, for no answer that rests on it outlives the process. It reaches back [`KEPT`] entries. Where it cannot
//!   tell, it says so ([`Changed::since`] gives `None`): after more than that, for a mark of another open, where the index was made again
//!   since or a damaged record was met for the first time, for then an answer can be another though nothing was written, and always
//!   while records of this device are lost.
//!
//! An entry comes after its commit, so for a moment a reader can see the change and not the entry. Who gives out an answer has to
//! know whether somebody was writing meanwhile. That is step 3's to build, and not in here.
#![allow(dead_code)] // until step 3 reads it
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use ceg_store::log::Change;
use ceg_store::types::{Id, Space};

use super::spaces::{self, *};

/// So many entries are kept, about 3 MB. One list of some thousand chunks makes one for each.
pub(super) const KEPT: usize = 65_536;

/// What a fact is about. The key beside it is 32 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum FactKind {
    /// Whether a blob is here. By its hash.
    Blob,
    /// The rows a blob came under. By its hash.
    CameUnder,
    /// An erasure, and whether it is finished. By its notice, or by the store's own word about a row.
    Erasure,
    /// Something is erased. By the store's hash of the plane and the record's name.
    Tombstone,
    /// What is left of a row that was dropped. By the row.
    Stub,
    /// A sealed copy of private words. By the words' digest, and by the address of the sealed bytes.
    Seal,
    /// A stream's list, heads and producer. By the hash of the stream's id. A chunk that comes changes none of it.
    Stream,
    /// The chunks of a stream and their places. By the hash of the stream's id.
    Place,
    /// Which lists and places name a blob. By its hash, also of one that is not here.
    Named,
}

/// What a change in a space tells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Tells {
    /// Of this kind, by the first 32 bytes of the key.
    First(FactKind),
    /// Of two things: by the first 32 bytes and by the 32 behind them.
    Two(FactKind, FactKind),
    /// Nothing, for no gate of a file or a row reads it. The reason names who does.
    Unread(&'static str),
    /// Nothing, though a gate reads it. Why no answer hangs on it alone.
    Needless(&'static str),
}

use FactKind::*;
use Tells::*;

/// Every space, once.
pub(super) const TABLE: &[(Space, Tells)] = &[
    // ---- what a gate of a file or a row hangs on
    (BLOB, First(Blob)),
    (BLOBS_RECEIVED, First(CameUnder)),
    (PURGE_NOTICES, First(Erasure)),
    (TOMBSTONED, First(Tombstone)),
    (ROW_STUBS, First(Stub)),
    (SEAL, First(Seal)),
    (SEAL_AT, First(Seal)),
    (STREAM, First(Stream)),
    (STREAM_HEAD, First(Stream)),
    // the same file under a second stream: a stream more for a list that is here already
    (DAG_OF_STREAM, Two(Stream, Named)),
    (STREAM_CHUNK, First(Place)),
    (STREAM_OF_CHUNK, First(Named)),
    (DAG_OF_CHUNK, First(Named)),
    (CHILD_ROOT, First(Named)),
    // ---- what a gate reads and does not hang on
    (BLOB_GOING, Needless("whether the blob is here is said by `BLOB`, which goes in the commit that writes this")),
    (TOMBSTONES, Needless("a gate comes here from `TOMBSTONED` or from the notice, written in the same commit")),
    (VOICE_PROOF, Needless("a reading has just proven the statement; it goes with the statement, which moves the row")),
    // ---- the rest
    (DEVICE, Unread("how this device is set")),
    (RECEIPTS, Unread("a new one moves its row, and the list of the rows has it")),
    (ROOT_EDGES, Unread("nothing writes it yet")),
    (ROWS_DROPPING, Unread("a drop under way; its end moves the row")),
    (BLOB_ROOM, Unread("who a blob is listed for; the gates go by the rows")),
    (BLOB_EPOCH, Unread("which key opens a blob")),
    (DAG_CHUNK, Unread("the gates read the list's own bytes, and `DAG_OF_STREAM` is written with this")),
    (STREAM_COUNT, Unread("a limit for the next chunk that is put")),
    (ROOT_CHILD, Unread("read by a delete alone")),
    (BLOB_GRANT, Unread("a wrapped key, for who opens a blob or hands on its key")),
    (CONTENT_MASTER, Unread("this device's own key")),
    (CONTENT_KEM, Unread("this device's own key pair")),
    (TREE_CACHE, Unread("what may be thrown out of the cache")),
    (FOLD, Unread("what became of an accord's row or a founding bundle: for the accord's doors")),
    (HALTS, Unread("for the accord's doors")),
    (KEYS, Unread("worked out from held key records; the gates read the records")),
    (REVOCATIONS, Unread("worked out from held revocations; the gates read the rows")),
    (PURGE_ORDER, Unread("the order of the notices, for a list of them")),
    (ATTESTATIONS, Unread("for the doors of attestations and an erasure")),
    (REMOVAL_ACKS, Unread("which requests this person has answered, for a list of them")),
    (PEERS, Unread("who announced itself, for the transport")),
    (ROUTES, Unread("where a key is reached, for the transport")),
    (DIAL_HINTS, Unread("how a node is dialled, for the transport")),
    (BLACKHOLE, Unread("whom the transport denies")),
    (SCOPE_BLOB, Unread("symbols that the host sealed itself")),
    (KEEP_EPOCHS, Unread("how many keys of a room to keep")),
    (AGENT_NOTES, Unread("the agent's records")),
    (AGENT_NOTES_NAMED, Unread("the agent's records")),
    (AGENT_NOTES_GIVEN, Unread("the agent's records")),
    (AGENT_VIEWS, Unread("the agent's records")),
    (AGENT_BESIDE, Unread("the agent's records")),
    (AGENT_ORIGIN, Unread("the agent's records")),
    (AGENT_FEED, Unread("the agent's records")),
    (NAMES_UNDER_WAY, Unread("the agent's records")),
    (GRAPH_NODES, Unread("the agent's graph")),
    (GRAPH_EDGES, Unread("the agent's graph")),
    (GRAPH_EDGES_AT, Unread("the agent's graph")),
];

/// The line of a space.
pub(super) const fn tells(space: Space) -> Option<Tells> {
    let mut at = 0;
    while at < TABLE.len() {
        if TABLE[at].0 == space {
            return Some(TABLE[at].1);
        }
        at += 1;
    }
    None
}

/// Whether the table says that no gate reads it.
#[cfg(feature = "ceg-under-test")]
pub(super) fn is_unread(space: Space) -> bool {
    matches!(tells(space), None | Some(Unread(_)))
}

/// The build of the tests stops here if a space of `spaces.rs` has no line in [`TABLE`]: say what a change there tells, or why nothing.
#[cfg(test)]
const _: () = {
    let mut at = 0;
    while at < spaces::ALL.len() {
        assert!(
            tells(spaces::ALL[at].1).is_some(),
            "a space has no line in changed::TABLE"
        );
        at += 1;
    }
    assert!(
        TABLE.len() == spaces::ALL.len(),
        "a space has two lines in changed::TABLE"
    );
};

/// One entry: an answer to a question about this may be another.
pub(crate) type Entry = (FactKind, Id);

/// How far somebody has read the list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FactMark {
    /// Of which open, and of which list since.
    list: u64,
    /// The entries there had been.
    count: u64,
    /// What was found broken by then.
    broken: Broken,
}

/// What can make an answer another though nothing was written. Both only grow.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Broken {
    /// How often the index broke while the store ran.
    pub(super) index: usize,
    /// How many damaged records were met.
    pub(super) met: u64,
}

/// A number that no list of this process had.
fn new_list() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

struct List {
    /// Another one after a change that has no line.
    number: u64,
    /// All entries there have been.
    count: u64,
    /// The last of them.
    last: VecDeque<Entry>,
}

pub(super) struct Changed(Mutex<List>);

impl Default for Changed {
    fn default() -> Self {
        Self(Mutex::new(List {
            number: new_list(),
            count: 0,
            last: VecDeque::new(),
        }))
    }
}

impl Changed {
    fn list(&self) -> MutexGuard<'_, List> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// These facts may have changed. Said after the commit, also of one that gave an error, for it may be there all the same.
    pub(super) fn note(&self, changes: &[Change]) {
        let mut entries = vec![];
        let mut all_told = true;
        for c in changes {
            all_told &= entries_of(c.space, c.key, &mut entries);
        }
        if all_told && entries.is_empty() {
            return;
        }
        let mut list = self.list();
        if !all_told {
            // nobody can be told what it was
            list.number = new_list();
            list.last.clear();
            return;
        }
        for entry in entries {
            if list.last.len() == KEPT {
                list.last.pop_front();
            }
            list.last.push_back(entry);
            list.count += 1;
        }
    }

    /// The entries since this mark, the oldest first, and the mark now. Without a mark: none, and the mark now. `None`: it cannot be
    /// said, so any answer may be another; ask without a mark then.
    pub(super) fn since(
        &self,
        mark: Option<&FactMark>,
        broken: Broken,
    ) -> Option<(FactMark, Vec<Entry>)> {
        let list = self.list();
        let now = FactMark {
            list: list.number,
            count: list.count,
            broken,
        };
        let Some(mark) = mark else {
            return Some((now, vec![]));
        };
        if mark.list != now.list || mark.broken != now.broken {
            return None;
        }
        let new = usize::try_from(now.count.checked_sub(mark.count)?).ok()?;
        let from = list.last.len().checked_sub(new)?;
        Some((now, list.last.range(from..).copied().collect()))
    }
}

/// What a change of this key tells. `false`: it cannot be said.
fn entries_of(space: Space, key: &[u8], entries: &mut Vec<Entry>) -> bool {
    let mut add = |kind, from: usize| {
        let id = key
            .get(from..from + 32)
            .and_then(|id| Id::try_from(id).ok());
        entries.extend(id.map(|id| (kind, id)));
        id.is_some()
    };
    match tells(space) {
        // beside the notices, under a fixed word: their order, and what is said when records are lost. Then the list says nothing anyway
        Some(First(Erasure)) if key.len() < 32 => true,
        Some(First(kind)) => add(kind, 0),
        Some(Two(one, two)) => add(one, 0) && add(two, 32),
        Some(Unread(_) | Needless(_)) => true,
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WELL: Broken = Broken { index: 0, met: 0 };

    fn id(n: u8) -> Id {
        [n; 32]
    }

    fn change(space: Space, key: &[u8]) -> Change<'_> {
        let value = Some(&b"1"[..]);
        Change { space, key, value }
    }

    /// What is told of one change.
    fn told(space: Space, key: &[u8]) -> Option<Vec<Entry>> {
        let list = Changed::default();
        let (mark, none) = list.since(None, WELL).unwrap();
        assert_eq!(none, []);
        list.note(&[change(space, key)]);
        list.since(Some(&mark), WELL).map(|(_, entries)| entries)
    }

    /// Written out here once more, by hand from step 3's table: so a line that is changed or taken out above is seen.
    #[test]
    fn each_space_tells_what_step_3_asks_for() {
        let key = [id(1), id(2), id(3)].concat();
        let one = |kind| vec![(kind, id(1))];
        let of = [
            (BLOB, one(Blob)),
            (BLOBS_RECEIVED, one(CameUnder)),
            (PURGE_NOTICES, one(Erasure)),
            (TOMBSTONED, one(Tombstone)),
            (ROW_STUBS, one(Stub)),
            (SEAL, one(Seal)),
            (SEAL_AT, one(Seal)),
            (STREAM, one(Stream)),
            (STREAM_HEAD, one(Stream)),
            (DAG_OF_STREAM, vec![(Stream, id(1)), (Named, id(2))]),
            (STREAM_CHUNK, one(Place)),
            (STREAM_OF_CHUNK, one(Named)),
            (DAG_OF_CHUNK, one(Named)),
            (CHILD_ROOT, one(Named)),
        ];
        for (name, space) in spaces::ALL {
            let expected = of.iter().find(|(s, _)| s == space).map(|(_, e)| e.clone());
            assert_eq!(
                told(*space, &key),
                Some(expected.unwrap_or_default()),
                "{name}"
            );
        }
    }

    #[test]
    fn a_change_that_nobody_describes_makes_the_list_say_nothing() {
        // the numbers of `spaces.rs` end before this one
        assert_eq!(told(250, &id(1)), None);
        // a key that is no 32 bytes
        assert_eq!(told(BLOB, b"short"), None);
        assert_eq!(told(DAG_OF_STREAM, &id(1)), None);
        // but for the two words beside the notices
        assert_eq!(told(PURGE_NOTICES, b"last"), Some(vec![]));
        // and then it goes on
        let list = Changed::default();
        list.note(&[change(250, b"")]);
        let (mark, _) = list.since(None, WELL).unwrap();
        list.note(&[change(BLOB, &id(4))]);
        let (_, entries) = list.since(Some(&mark), WELL).unwrap();
        assert_eq!(entries, [(Blob, id(4))]);
    }

    #[test]
    fn each_looks_from_its_own_mark() {
        let list = Changed::default();
        let (first, _) = list.since(None, WELL).unwrap();
        list.note(&[
            change(BLOB, &id(1)),
            change(DEVICE, b"x"),
            change(SEAL, &id(2)),
        ]);
        let (second, entries) = list.since(Some(&first), WELL).unwrap();
        assert_eq!(entries, [(Blob, id(1)), (Seal, id(2))]);
        // what tells nothing moves no mark
        list.note(&[change(DEVICE, b"x")]);
        assert_eq!(list.since(Some(&second), WELL), Some((second, vec![])));
        list.note(&[change(ROW_STUBS, &id(3))]);
        let (_, entries) = list.since(Some(&second), WELL).unwrap();
        assert_eq!(entries, [(Stub, id(3))]);
        assert_eq!(list.since(Some(&first), WELL).unwrap().1.len(), 3);
    }

    #[test]
    fn it_says_when_it_cannot_tell() {
        let list = Changed::default();
        let (mark, _) = list.since(None, WELL).unwrap();
        // of another list
        assert_eq!(Changed::default().since(Some(&mark), WELL), None);
        // something broke
        for broken in [Broken { index: 1, met: 0 }, Broken { index: 0, met: 1 }] {
            assert_eq!(list.since(Some(&mark), broken), None);
            let (mark, _) = list.since(None, broken).unwrap();
            assert!(list.since(Some(&mark), broken).is_some());
        }
        // as far back as it reaches, and one more
        let key = id(1);
        let all = vec![change(BLOB, &key); KEPT];
        list.note(&all);
        assert_eq!(list.since(Some(&mark), WELL).unwrap().1.len(), KEPT);
        list.note(&all[..1]);
        assert_eq!(list.since(Some(&mark), WELL), None);
        assert_eq!(list.list().last.len(), KEPT);
    }

    /// Over a real store: what is written is told, also when it waits, and what is met as damaged ends every mark.
    #[tokio::test]
    async fn the_store_tells_of_its_own_writes() {
        let ceg = crate::store::ceg::CegBackend::open_in_memory()
            .await
            .unwrap();
        let store = &ceg.open.store;
        let (mark, _) = store.facts_changed_since(None).unwrap();
        store.change(&[change(BLOB, &id(1))]).unwrap();
        store.later(&[change(SEAL, &id(2))]).unwrap();
        let (mark, entries) = store.facts_changed_since(Some(&mark)).unwrap();
        assert_eq!(entries, [(Blob, id(1)), (Seal, id(2))]);
        // written now, and told already
        store.flush().unwrap();
        assert_eq!(store.facts_changed_since(Some(&mark)), Some((mark, vec![])));
        let absence = store.absence();
        absence.damaged_fact(BLOB, &id(1));
        assert_eq!(store.facts_changed_since(Some(&mark)), None);
        let (mark, _) = store.facts_changed_since(None).unwrap();
        // the same one again is nothing new; mended and met once more it is
        absence.damaged_fact(BLOB, &id(1));
        assert!(store.facts_changed_since(Some(&mark)).is_some());
        store.change(&[change(BLOB, &id(1))]).unwrap();
        let (mark, _) = store.facts_changed_since(Some(&mark)).unwrap();
        absence.damaged_fact(BLOB, &id(1));
        assert_eq!(store.facts_changed_since(Some(&mark)), None);
        let (mark, _) = store.facts_changed_since(None).unwrap();
        absence.damaged_statement(id(3));
        assert_eq!(store.facts_changed_since(Some(&mark)), None);
    }

    /// The index breaks under a running store and is made again: an answer can be another since, though nothing was written.
    #[tokio::test]
    async fn an_index_made_again_ends_every_mark() {
        let folder = tempfile::tempdir().unwrap();
        let at = async || {
            crate::store::ceg::CegBackend::open(folder.path())
                .await
                .unwrap()
        };
        let ids: Vec<Id> = (0..20_000u32)
            .map(|n| {
                let mut id = id(0);
                id[..4].copy_from_slice(&n.wrapping_mul(2_654_435_761).to_be_bytes());
                id
            })
            .collect();
        let ceg = at().await;
        for part in ids.chunks(1000) {
            let changes: Vec<Change> = part.iter().map(|id| change(BLOB, id)).collect();
            ceg.open.store.change(&changes).unwrap();
        }
        drop(ceg);
        let ceg = at().await;
        let store = &ceg.open.store;
        let (mark, _) = store.facts_changed_since(None).unwrap();
        // most of the index is another
        let index = std::fs::read_dir(folder.path())
            .unwrap()
            .map(|f| f.unwrap().path())
            .find(|f| {
                f.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("index")
            })
            .expect("the index");
        let mut bytes = std::fs::read(&index).unwrap();
        bytes[20_000..].fill(0x5A);
        std::fs::write(&index, bytes).unwrap();
        assert_eq!(store.facts(BLOB, &[], usize::MAX).unwrap().len(), ids.len());
        assert_eq!(store.index_news().len(), 1, "it was made again");
        assert_eq!(store.facts_changed_since(Some(&mark)), None);
        assert!(store.facts_changed_since(None).is_some());
    }

    /// While records of this device are lost nothing can be said, not even where one is now.
    #[cfg(feature = "ceg-under-test")]
    #[tokio::test]
    async fn what_is_lost_ends_every_mark() {
        let folder = tempfile::tempdir().unwrap();
        let ceg = crate::store::ceg::CegBackend::open(folder.path())
            .await
            .unwrap();
        ceg.open.store.change(&[change(BLOB, &id(1))]).unwrap();
        assert!(ceg.open.store.facts_changed_since(None).is_some());
        drop(ceg);
        crate::store::ceg::for_tests::say_facts_were_lost(folder.path()).unwrap();
        let ceg = crate::store::ceg::CegBackend::open(folder.path())
            .await
            .unwrap();
        assert!(ceg.news().records_lost);
        assert!(ceg.open.store.facts_changed_since(None).is_none());
    }
}
