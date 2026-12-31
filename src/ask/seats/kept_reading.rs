//! v63.6.0 (CIRISServer#1121) — **a conclusion is kept for the rows it was
//! made over**. Every question about a room, a person's keys or a node's owner
//! concludes its rows in the Kernel's seven steps, and one row stored in a
//! private room asks several such questions over the same rows. What the steps
//! find is a function of the presented rows and the law alone (no clock, no
//! reader), and it is five sets of row ids; so they are kept under a
//! fingerprint of exactly those rows, and the next question over the same rows
//! starts from them.
//!
//! Nothing here decides anything, and nothing goes stale: a row that arrives,
//! a further voice, or any presented fact that changes gives another
//! fingerprint. The answers themselves are still the Kernel's, asked over the
//! same concluded set. Kept in memory only, and bounded.

use std::any::Any;
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use sha2::{Digest, Sha256};

use crate::present::{Id, PRow};

/// The ids kept in one half of the store. Two halves are held at most: the
/// older is dropped whole when the newer is full.
const IDS_PER_HALF: usize = 100_000;

/// What steps 1 to 5 find.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Reading {
    /// Step 1: the rows of the key lane that conclude.
    pub(super) key_lane: BTreeSet<Id>,
    /// Step 3: the self rosters' ends.
    pub(super) roster: BTreeSet<Id>,
    /// Step 4: the counts final by acknowledgement.
    pub(super) final_: BTreeSet<Id>,
}

/// What steps 6 and 7 find, with no window tables.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Steps {
    /// Step 6, under the key view (with its middle pass, where it had one).
    pub(super) c2: BTreeSet<Id>,
    /// Step 7, under the key view and the links of step 6.
    pub(super) c3: BTreeSet<Id>,
}

/// One set of rows' kept conclusion.
#[derive(Clone, Debug)]
pub(super) struct Kept {
    pub(super) reading: Arc<Reading>,
    /// `None` until a question without window tables has asked.
    pub(super) steps: Option<Arc<Steps>>,
}

impl Kept {
    fn ids(&self) -> usize {
        let r = &self.reading;
        let s = self.steps.as_ref().map_or(0, |s| s.c2.len() + s.c3.len());
        1 + r.key_lane.len() + r.roster.len() + r.final_.len() + s
    }
}

#[derive(Default)]
struct Store {
    new: HashMap<[u8; 32], Kept>,
    old: HashMap<[u8; 32], Kept>,
    ids: usize,
}

impl Store {
    fn get(&mut self, k: &[u8; 32]) -> Option<Kept> {
        if let Some(v) = self.new.get(k) {
            return Some(v.clone());
        }
        let v = self.old.remove(k)?;
        self.put(*k, v.clone());
        Some(v)
    }

    fn put(&mut self, k: [u8; 32], v: Kept) {
        let n = v.ids();
        if n > IDS_PER_HALF {
            return;
        }
        if self.ids + n > IDS_PER_HALF {
            self.old = std::mem::take(&mut self.new);
            self.ids = 0;
        }
        self.ids += n;
        if let Some(before) = self.new.insert(k, v) {
            self.ids = self.ids.saturating_sub(before.ids());
        }
    }
}

fn store() -> &'static Mutex<Store> {
    static STORE: OnceLock<Mutex<Store>> = OnceLock::new();
    STORE.get_or_init(Mutex::default)
}

/// What is kept for the rows of fingerprint `k`.
pub(super) fn get(k: &[u8; 32]) -> Option<Kept> {
    store()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(k)
}

/// Keep `v` for the rows of fingerprint `k`.
pub(super) fn put(k: [u8; 32], v: Kept) {
    store()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .put(k, v);
}

/// The answers kept in one half of theirs.
const ANSWERS_PER_HALF: usize = 2_048;

type Answer = Arc<dyn Any + Send + Sync>;

#[derive(Default)]
struct Answers {
    new: HashMap<[u8; 32], Answer>,
    old: HashMap<[u8; 32], Answer>,
}

impl Answers {
    fn get(&mut self, k: &[u8; 32]) -> Option<Answer> {
        if let Some(v) = self.new.get(k) {
            return Some(v.clone());
        }
        let v = self.old.remove(k)?;
        self.put(*k, v.clone());
        Some(v)
    }

    fn put(&mut self, k: [u8; 32], v: Answer) {
        if self.new.len() >= ANSWERS_PER_HALF {
            self.old = std::mem::take(&mut self.new);
        }
        self.new.insert(k, v);
    }
}

fn answers() -> &'static Mutex<Answers> {
    static ANSWERS: OnceLock<Mutex<Answers>> = OnceLock::new();
    ANSWERS.get_or_init(Mutex::default)
}

fn answer_key(rows: &[u8; 32], question: &str) -> [u8; 32] {
    Sha256::new()
        .chain_update(rows)
        .chain_update(question.as_bytes())
        .finalize()
        .into()
}

/// The answer kept for `question` over the rows of fingerprint `rows`.
pub(crate) fn kept_answer<T: Send + Sync + 'static>(
    rows: Option<[u8; 32]>,
    question: &str,
) -> Option<Arc<T>> {
    let k = answer_key(&rows?, question);
    let kept = answers()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&k)?;
    let v = kept.downcast::<T>().ok()?;
    crate::ask::counters::bump(&crate::ask::counters::SETS_CONCLUDED_SHARED);
    Some(v)
}

/// Keep `v` as the answer to `question` over the rows of fingerprint `rows`.
pub(crate) fn keep_answer<T: Send + Sync + 'static>(
    rows: Option<[u8; 32]>,
    question: &str,
    v: T,
) -> Arc<T> {
    let v = Arc::new(v);
    if let Some(rows) = rows {
        answers()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .put(answer_key(&rows, question), v.clone());
    }
    v
}

/// The answer to `question` over the rows of fingerprint `rows`: the one kept,
/// else `ask`'s, then kept. `question` must spell out everything `ask` reads
/// beside those rows and the law. With no fingerprint nothing is kept. No lock
/// is held while `ask` runs.
pub(super) fn answer<T: Send + Sync + 'static>(
    rows: Option<[u8; 32]>,
    question: &str,
    ask: impl FnOnce() -> T,
) -> Arc<T> {
    kept_answer(rows, question).unwrap_or_else(|| keep_answer(rows, question, ask()))
}

/// Collects what is formatted, so that it is hashed in one piece per row and not
/// member by member.
struct IntoBuf<'a>(&'a mut Vec<u8>);

impl std::fmt::Write for IntoBuf<'_> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

/// The fingerprint of `rows`, in their order: every member of every row. The
/// row is taken apart by name, so a member added to it does not compile until
/// it is written here.
pub(super) fn fingerprint(rows: &[PRow]) -> [u8; 32] {
    let mut h = Sha256::new();
    let mut buf: Vec<u8> = Vec::with_capacity(16 * 1024);
    for r in rows {
        buf.clear();
        let PRow {
            id,
            signer,
            names,
            refs,
            row_type,
            family,
            sub,
            author,
            asserted_at_ms,
            payload,
            voices,
            seat,
            win,
            key,
            content,
            aud,
            standing,
            mls,
            grant,
        } = r;
        // The payload by its bytes: it is most of a row. Its length first, so
        // that no two rows run into each other.
        let body = payload.as_ref().map(ciris_verify_core::cde::encode);
        buf.push(u8::from(body.is_some()));
        let body = body.unwrap_or_default();
        buf.extend_from_slice(&(body.len() as u64).to_be_bytes());
        buf.extend_from_slice(&body);
        let mut w = IntoBuf(&mut buf);
        // `+`: whole row ids (`RowId`'s `Debug` shortens them otherwise, and a
        // short id can be made to match). Writing into a hash cannot fail.
        let _ = write!(
            w,
            "{id:+?}{signer:+?}{names:+?}{refs:+?}{row_type:+?}{family:+?}{sub:+?}{author:+?}\
             {asserted_at_ms:+?}{voices:+?}{seat:+?}{win:+?}{key:+?}{content:+?}{aud:+?}\
             {standing:+?}{mls:+?}{grant:+?}\u{1e}"
        );
        h.update(&buf);
    }
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::federation::edition2::names::RowId;

    #[test]
    fn a_row_id_is_written_whole_wherever_it_stands() {
        let (mut a, mut b) = ([7u8; 32], [7u8; 32]);
        a[31] = 1;
        b[31] = 2;
        // Alike in a log line, apart in a fingerprint, nested or not.
        assert_eq!(format!("{:?}", RowId(a)), format!("{:?}", RowId(b)));
        assert_ne!(format!("{:+?}", RowId(a)), format!("{:+?}", RowId(b)));
        let set = |i| Some(BTreeSet::from([RowId(i)]));
        assert_ne!(format!("{:+?}", set(a)), format!("{:+?}", set(b)));
    }

    #[test]
    fn the_store_is_bounded_and_keeps_what_is_asked_for() {
        let kept = |n: usize| Kept {
            reading: Arc::new(Reading {
                key_lane: (0..n)
                    .map(|i| {
                        let mut id = [0; 32];
                        id[..8].copy_from_slice(&(i as u64).to_be_bytes());
                        RowId(id)
                    })
                    .collect(),
                roster: BTreeSet::new(),
                final_: BTreeSet::new(),
            }),
            steps: None,
        };
        let mut s = Store::default();
        s.put([0; 32], kept(1));
        for i in 1..=60u8 {
            s.put([i; 32], kept(9_999));
            assert!(s.get(&[0; 32]).is_some(), "asked for every time: kept");
            let held: usize = s.new.values().chain(s.old.values()).map(Kept::ids).sum();
            assert!(held <= 2 * IDS_PER_HALF, "{held}");
        }
        assert!(s.get(&[1; 32]).is_none(), "never asked for again: dropped");
        s.put([99; 32], kept(IDS_PER_HALF + 1));
        assert!(s.get(&[99; 32]).is_none(), "one too large is not kept");
    }
}
