//! Differences planted on purpose, around ONE side, to prove the test.
//!
//! `BESIDE_PLANT` names one (`drop:edition2_voices`, `still-generation`, ...,
//! see [`Plant::parse`]). [`Planted`] wraps side B's directory. Everything the
//! test gives to the directory goes through it: the reads, and the doors
//! `Door::Ask` and `Door::Put`. The engine's own doors and readings hold their
//! backend themselves and do not pass here.
//!
//! With `rare:` in front, a plant touches about one answer in sixteen.

use ciris_persist::federation::edition2::door::AdmittedRow;
use ciris_persist::federation::edition2::index_reads::{RowHead, RowSelector};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::receipts::receipts_of;
use ciris_persist::federation::edition2::store::{Changed, Generation};
#[allow(clippy::wildcard_imports)]
use ciris_persist::federation::*;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

/// Every function a list, a page or a value can be spoilt in.
pub const LISTS: [&str; 17] = [
    "edition2_statements_about",
    "edition2_rows_authored_in_family",
    "edition2_rows_of_key",
    "edition2_rows_open_of_key",
    "edition2_rows_addressed_to",
    "edition2_rows_of_family",
    "edition2_subs_of_family",
    "edition2_rows_at_address",
    "edition2_rows_where",
    "edition2_voices",
    "edition2_first_held_each",
    "edition2_rows_naming",
    "edition2_objects",
    "edition2_statements_since",
    "edition2_statement_ids_since",
    "purge_tombstones_of",
    "list_purge_executions_since",
];
pub const PAGES: [&str; 6] = [
    "edition2_rows_of_key",
    "edition2_rows_open_of_key",
    "edition2_rows_addressed_to",
    "edition2_subs_of_family",
    "edition2_statements_since",
    "edition2_statement_ids_since",
];
/// Functions that answer one value, a map of heads, or the changed rows.
pub const VALUES: [&str; 8] = [
    "edition2_statement",
    "edition2_first_held_us",
    "purge_tombstoned",
    "purge_execution",
    "purge_row_stub",
    "lookup_public_key",
    "edition2_row_heads",
    "edition2_changed_since",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Nothing: the wrapper alone, which must make no difference.
    Nothing,
    /// A read drops its last row (or answers "none" for one value).
    Drop(String),
    /// A read gives its last two rows in the other order.
    Swap(String),
    /// A page after the first begins one row late.
    Late(String),
    /// A put loses the second voice of a row, and says it kept it.
    LoseVoice,
    /// A put does not take the receipts a later copy of a statement brings.
    LoseReceipts,
    /// An erasure leaves the row found by its family.
    LeaveInFamily,
    /// An erasure leaves the row found by its `sub`.
    LeaveBySub,
    /// The generation does not move.
    StillGeneration,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plant {
    pub kind: Kind,
    pub rare: bool,
}

impl Plant {
    pub fn parse(s: &str) -> Result<Plant, String> {
        let (rare, s) = s.strip_prefix("rare:").map_or((false, s), |r| (true, r));
        let (what, of) = s.split_once(':').unwrap_or((s, ""));
        let known = |names: &[&str]| {
            names
                .contains(&of)
                .then(|| of.to_owned())
                .ok_or(format!("no plant {what} in {of:?}; it can be in {names:?}"))
        };
        let kind = match what {
            "nothing" => Kind::Nothing,
            "drop" if VALUES.contains(&of) => Kind::Drop(of.to_owned()),
            "drop" => Kind::Drop(known(&LISTS)?),
            "swap" => Kind::Swap(known(&LISTS)?),
            "late" => Kind::Late(known(&PAGES)?),
            "lose-voice" => Kind::LoseVoice,
            "lose-receipts" => Kind::LoseReceipts,
            "leave-in-family" => Kind::LeaveInFamily,
            "leave-by-sub" => Kind::LeaveBySub,
            "still-generation" => Kind::StillGeneration,
            _ => return Err(format!("no such plant: {s:?}")),
        };
        Ok(Plant { kind, rare })
    }

    /// The name [`Plant::parse`] reads.
    pub fn name(&self) -> String {
        let n = match &self.kind {
            Kind::Nothing => "nothing".to_owned(),
            Kind::Drop(f) => format!("drop:{f}"),
            Kind::Swap(f) => format!("swap:{f}"),
            Kind::Late(f) => format!("late:{f}"),
            Kind::LoseVoice => "lose-voice".to_owned(),
            Kind::LoseReceipts => "lose-receipts".to_owned(),
            Kind::LeaveInFamily => "leave-in-family".to_owned(),
            Kind::LeaveBySub => "leave-by-sub".to_owned(),
            Kind::StillGeneration => "still-generation".to_owned(),
        };
        if self.rare {
            format!("rare:{n}")
        } else {
            n
        }
    }

    /// Every plant there is, by name.
    pub fn all() -> Vec<String> {
        let mut out = vec!["nothing".to_owned()];
        for l in LISTS.iter().chain(&VALUES) {
            out.push(format!("drop:{l}"));
        }
        out.extend(LISTS.iter().map(|l| format!("swap:{l}")));
        out.extend(PAGES.iter().map(|l| format!("late:{l}")));
        for p in [
            "lose-voice",
            "lose-receipts",
            "leave-in-family",
            "leave-by-sub",
            "still-generation",
        ] {
            out.push(p.to_owned());
        }
        out
    }
}

pub struct Planted {
    inner: Arc<dyn FederationDirectory>,
    plant: Plant,
    /// How often the plant changed something.
    pub fired: Arc<AtomicU64>,
    /// The rows this side was given and kept.
    seen: Mutex<BTreeMap<RowId, (String, String)>>,
    generation: Mutex<Option<Generation>>,
}

impl Planted {
    pub fn new(inner: Arc<dyn FederationDirectory>, plant: Plant, fired: Arc<AtomicU64>) -> Self {
        Planted {
            inner,
            plant,
            fired,
            seen: Mutex::default(),
            generation: Mutex::default(),
        }
    }

    /// Tell the wrapper that a row was kept (the engine's door does not pass
    /// here).
    pub fn saw(&self, row: &AdmittedRow) {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(row.row_id, (row.family.clone(), row.sub.clone()));
    }

    /// Go on with what an earlier wrapper of the same store remembers.
    pub fn take_memory(&self, old: &Planted) {
        let was = |m: &Mutex<BTreeMap<RowId, (String, String)>>| {
            m.lock().unwrap_or_else(PoisonError::into_inner).clone()
        };
        *self.seen.lock().unwrap_or_else(PoisonError::into_inner) = was(&old.seen);
        *self
            .generation
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = *old
            .generation
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
    }

    fn fire(&self) {
        self.fired.fetch_add(1, Ordering::Relaxed);
    }

    /// Is this answer one the plant touches? The answer itself decides, so
    /// the same question gets the same answer again.
    fn hit(&self, answer: &str) -> bool {
        if !self.plant.rare {
            return true;
        }
        let h = answer.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
        });
        (h >> 32) % 16 == 0
    }

    fn list<T: std::fmt::Debug>(&self, name: &str, after: bool, mut v: Vec<T>) -> Vec<T> {
        match &self.plant.kind {
            Kind::Drop(n) if n == name && !v.is_empty() && self.hit(&format!("{v:?}")) => {
                self.fire();
                v.pop();
            }
            Kind::Swap(n) if n == name && v.len() > 1 && self.hit(&format!("{v:?}")) => {
                self.fire();
                let k = v.len();
                v.swap(k - 1, k - 2);
            }
            Kind::Late(n) if n == name && after && !v.is_empty() && self.hit(&format!("{v:?}")) => {
                self.fire();
                v.remove(0);
            }
            _ => {}
        }
        v
    }

    fn one<T: std::fmt::Debug>(&self, name: &str, v: Option<T>) -> Option<T> {
        match &self.plant.kind {
            Kind::Drop(n) if n == name && v.is_some() && self.hit(&format!("{v:?}")) => {
                self.fire();
                None
            }
            _ => v,
        }
    }

    fn heads(&self, name: &str, mut v: BTreeMap<RowId, RowHead>) -> BTreeMap<RowId, RowHead> {
        if let Kind::Drop(n) = &self.plant.kind {
            if n == name && !v.is_empty() && self.hit(&format!("{v:?}")) {
                self.fire();
                v.pop_last();
            }
        }
        v
    }

    fn changed(&self, name: &str, v: Changed) -> Changed {
        let (g, mut rows) = v?;
        if let Kind::Drop(n) = &self.plant.kind {
            if n == name && !rows.is_empty() && self.hit(&format!("{rows:?}")) {
                self.fire();
                rows.pop();
            }
        }
        Some((g, rows))
    }

    fn generation(&self, v: Option<Generation>) -> Result<Option<Generation>, Error> {
        if self.plant.kind != Kind::StillGeneration {
            return Ok(v);
        }
        let mut kept = self
            .generation
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(was) = *kept else {
            *kept = v;
            return Ok(v);
        };
        if v == Some(was) {
            return Ok(v);
        }
        // Not `hit`: the token is random, and the run must repeat. The count
        // of changes decides.
        if self.plant.rare && v.is_some_and(|g| g.seq % 16 != 0) {
            *kept = v;
            return Ok(v);
        }
        self.fire();
        Ok(Some(was))
    }

    async fn put(&self, row: &AdmittedRow) -> Result<bool, Error> {
        if self.plant.kind == Kind::LoseVoice {
            let held = self.inner.edition2_voices(&row.row_id).await?;
            let again = self.inner.edition2_statement(&row.statement_id).await?;
            if !held.is_empty() && again.is_none() && self.hit(&format!("{:?}", row.statement_id)) {
                self.fire();
                return Ok(true);
            }
        }
        if self.plant.kind == Kind::LoseReceipts
            && !receipts_of(&row.bytes).is_empty()
            && self
                .inner
                .edition2_statement(&row.statement_id)
                .await?
                .is_some()
            && self.hit(&format!("{:?}", row.bytes))
        {
            self.fire();
            return Ok(false);
        }
        let new = self.inner.put_edition2_statement(row).await?;
        self.saw(row);
        Ok(new)
    }

    /// The rows given once that `wanted` picks and that no longer stand.
    async fn left(
        &self,
        mut v: Vec<RowId>,
        wanted: impl Fn(&(String, String)) -> bool,
    ) -> Result<Vec<RowId>, Error> {
        let mine: Vec<RowId> = self
            .seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(id, k)| wanted(k) && !v.contains(id))
            .map(|(id, _)| *id)
            .collect();
        for id in mine {
            if self.hit(&format!("{id:?}")) && self.inner.edition2_voices(&id).await?.is_empty() {
                self.fire();
                v.push(id);
            }
        }
        v.sort();
        Ok(v)
    }

    async fn left_in_family(&self, family: &str, v: Vec<RowId>) -> Result<Vec<RowId>, Error> {
        if self.plant.kind != Kind::LeaveInFamily {
            return Ok(v);
        }
        self.left(v, |(f, _)| f == family).await
    }

    async fn left_where(&self, s: &RowSelector, v: Vec<RowId>) -> Result<Vec<RowId>, Error> {
        match s {
            RowSelector::Sub(sub) if self.plant.kind == Kind::LeaveBySub => {
                self.left(v, |(_, s)| s == sub).await
            }
            _ => Ok(v),
        }
    }
}

include!("planted_gen.rs");
