//! v63.9.0 (CIRISPersist#1398; CC 4.2.1.1, CC 4.2.1.3) — **the accord's halts on this node**,
//! as the kernel reads them (`k5::accord_halt::Halts`): who may stop the agents, how long one
//! holder's halt lasts, what confirms it and what ends it.
//!
//! What is held is presented: the root lane ([`accord_lane`]), each halt with the key that
//! signed it, each lifecycle row with the keys whose statements over it CIRISVerify reads as
//! a holder's. The kernel reads no clock and no order of arrival, so this node writes three
//! things down for it ([`HaltNotes`]): that a halt latched here with the fuse in force then,
//! the time counted since, and that a confirmation or a resumption was counted, with the time
//! of its halt then.
//!
//! The door that keeps the rows, and the stored record, are `federation::edition2::halt`.

use crate::ask::root::{accord_lane, AccordLane, RootError, RootLane};
use crate::federation::edition2::genesis::GenesisPlacement;
use crate::federation::edition2::ingest::statement_kid;
use crate::federation::edition2::names::{names_of, single, RowId};
use crate::federation::{Error, FederationDirectory};
use crate::present::k5::accord_halt::{HaltState, Halts, HeldHalt, Latch, Lifecycle, LifecycleRow};
use crate::present::root::{PBundle, PGrant};
use crate::present::{Id, Key};
use ciris_verify_core::accord_halt_latch::MonotonicReading;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::accord_halt::{
    named_head, verify_invocation_row, verify_lifecycle_row, HaltReading, HaltRefusal, HaltRoster,
    InvocationRow, InvokeKind, FAMILY_CONSTITUTIONAL, FAMILY_LIFECYCLE,
};
use ciris_verify_core::edition2::{identity_ref, Digest32};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// A row id as the record spells it, in lowercase hex.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct NotedRow(pub RowId);

impl Serialize for NotedRow {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0.hex())
    }
}

impl<'de> Deserialize<'de> for NotedRow {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut id = [0u8; 32];
        hex::decode_to_slice(String::deserialize(d)?, &mut id).map_err(serde::de::Error::custom)?;
        Ok(Self(RowId(id)))
    }
}

/// What this node has counted of one halt that latched here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotedHalt {
    /// The halt's row.
    pub halt: NotedRow,
    /// The milliseconds counted since it latched, on no wall clock.
    pub elapsed_ms: u64,
    /// The fuse in force when it latched, in seconds.
    pub fuse_secs: u64,
    /// When this node first held it, on its wall clock: a report nothing decides on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received_ms: Option<u64>,
    /// When, on this same count, a release before 63.9.0 saw it confirmed. That release did
    /// not always say by which row, and the halt stays confirmed all the same.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_ms: Option<u64>,
    /// The same of its resumption.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resumed_ms: Option<u64>,
    /// Where each process that counts for this store last left off, the latest last.
    #[serde(default)]
    pub seen: Vec<NotedTime>,
}

/// What one process counted last of a halt: its own clock, and the milliseconds the halt had.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotedTime {
    /// The process's reading. Every start of a process is a new `boot`.
    pub at: MonotonicReading,
    /// The halt's milliseconds then.
    pub elapsed_ms: u64,
}

/// How many processes' times are kept of one halt.
const TIMES_KEPT: usize = 32;

/// A read that has counted this many milliseconds more writes them down, so that a process
/// that is started again and again loses no more than this each time.
const WORTH_WRITING_MS: u64 = 10_000;

impl NotedHalt {
    /// Count the time to `now`, and answer whether that is to be written down at once.
    ///
    /// A process counts on its own clock, from what the halt had when that process first looked.
    /// Where two share a store the longer count stands: neither counts the other's time again,
    /// nor undoes it, and neither goes on from the other's (whose last look may have been after
    /// `now` was read). A process that looks for the first time counts nothing yet, so the time
    /// of a restart is none: a gap makes a halt longer, never shorter. A reading older than the
    /// last one counts nothing and is not written down, or the time between them would be
    /// counted twice. `now` is read after the record was.
    fn count_to(&mut self, now: MonotonicReading) -> bool {
        let Some(i) = self.seen.iter().position(|s| s.at.boot == now.boot) else {
            if self.seen.len() >= TIMES_KEPT {
                self.seen.remove(0);
            }
            self.seen.push(NotedTime {
                at: now,
                elapsed_ms: self.elapsed_ms,
            });
            return true;
        };
        let last = self.seen[i];
        let gone = now.monotonic_ms.saturating_sub(last.at.monotonic_ms);
        let own = last.elapsed_ms.saturating_add(gone);
        self.elapsed_ms = self.elapsed_ms.max(own);
        if gone > 0 {
            self.seen.remove(i);
            self.seen.push(NotedTime {
                at: now,
                elapsed_ms: own,
            });
        }
        gone >= WORTH_WRITING_MS || self.left_ms() == 0
    }

    /// What was written down of the same halt since this was read: the longer times.
    fn merge(&mut self, other: Self) {
        self.elapsed_ms = self.elapsed_ms.max(other.elapsed_ms);
        self.received_ms = self.received_ms.or(other.received_ms);
        self.confirmed_ms = self.confirmed_ms.or(other.confirmed_ms);
        self.resumed_ms = self.resumed_ms.or(other.resumed_ms);
        for theirs in other.seen {
            let boot = theirs.at.boot;
            match self.seen.iter_mut().find(|s| s.at.boot == boot) {
                Some(s) if s.at.monotonic_ms < theirs.at.monotonic_ms => *s = theirs,
                Some(_) => {}
                None => self.seen.insert(0, theirs),
            }
        }
    }

    /// The milliseconds left of its fuse.
    fn left_ms(&self) -> u64 {
        let fuse = self.fuse_secs.saturating_mul(1000);
        fuse.saturating_sub(self.elapsed_ms)
    }

    /// When an earlier release saw a row of `kind` count for it.
    fn seen(&self, kind: Lifecycle) -> Option<u64> {
        match kind {
            Lifecycle::Confirmed => self.confirmed_ms,
            Lifecycle::Active => self.resumed_ms,
        }
    }
}

/// **What this node has written down of an accord's halts.** Nothing is ever taken out: a halt
/// latches once.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaltNotes {
    /// Each halt that latched here, in the order they did.
    pub latched: Vec<NotedHalt>,
    /// Each confirmation and resumption counted here, by its row: the milliseconds its halt
    /// had counted then.
    pub counted: BTreeMap<NotedRow, u64>,
}

impl HaltNotes {
    /// The note of a halt, by its row.
    #[must_use]
    pub fn of(&self, halt: &RowId) -> Option<&NotedHalt> {
        self.latched.iter().find(|l| l.halt.0 == *halt)
    }

    /// Count the time of every fuse that still runs ([`NotedHalt::count_to`]): whether that is
    /// to be written down at once.
    fn count_to(&mut self, now: MonotonicReading) -> bool {
        let mut write = false;
        for l in self.latched.iter_mut().filter(|l| l.left_ms() > 0) {
            write |= l.count_to(now);
        }
        write
    }

    /// Take in what `stored` says beyond these notes: another process, or another task of this
    /// one, wrote it since they were read. A latch or a count of its own is not lost to a write
    /// of an older reading.
    fn merge(&mut self, stored: Self) {
        for theirs in stored.latched {
            match self.latched.iter_mut().find(|l| l.halt == theirs.halt) {
                Some(l) => l.merge(theirs),
                None => self.latched.push(theirs),
            }
        }
        for (row, ms) in stored.counted {
            let at = self.counted.entry(row).or_insert(ms);
            *at = (*at).min(ms);
        }
    }

    /// The notes as stored, of this release or of an earlier one. Nothing where none is
    /// stored. A record that does not read is said in the log, and what is held is then read
    /// again, from zero: every halt stands its fuse once more. `fuse_secs` is for a halt
    /// stored without its own.
    fn read(stored: Option<&str>, fuse_secs: u64) -> Self {
        let Some(json) = stored else {
            return Self::default();
        };
        if let Ok(notes) = serde_json::from_str::<Self>(json) {
            return notes;
        }
        let before = match serde_json::from_str::<Before>(json) {
            Ok(before) => before,
            Err(e) => {
                tracing::error!(
                    error = %e,
                    "the record of this accord's halts does not read: each halt held counts its fuse again"
                );
                return Self::default();
            }
        };
        let alone = before.halt.map(|halt| BeforeKept {
            halt,
            fuse_secs: None,
            confirmed_at_ms: None,
            resumed_at_ms: None,
        });
        let latched = before.halts.into_iter().chain(alone).map(|k| NotedHalt {
            halt: NotedRow(RowId(k.halt.halt_row)),
            elapsed_ms: k.halt.elapsed_ms,
            fuse_secs: k.fuse_secs.unwrap_or(fuse_secs),
            received_ms: k.halt.received_wall_ms,
            // Up to 63.6.2 it said that a halt was confirmed, and not when. It was in time.
            confirmed_ms: k.confirmed_at_ms.or(k.halt.confirmed.then_some(0)),
            resumed_ms: k.resumed_at_ms,
            seen: (before.checkpoint.iter())
                .map(|at| NotedTime {
                    at: *at,
                    elapsed_ms: k.halt.elapsed_ms,
                })
                .collect(),
        });
        Self {
            latched: latched.collect(),
            counted: BTreeMap::new(),
        }
    }
}

/// The record of a release before 63.9.0 (CIRISVerify's halt latch as JSON): each halt it had,
/// or from before 63.8.0 the one. It leaves out what it has nothing of.
#[derive(Deserialize)]
struct Before {
    halt: Option<BeforeHalt>,
    #[serde(default)]
    halts: Vec<BeforeKept>,
    checkpoint: Option<MonotonicReading>,
}

#[derive(Deserialize)]
struct BeforeKept {
    halt: BeforeHalt,
    fuse_secs: Option<u64>,
    confirmed_at_ms: Option<u64>,
    resumed_at_ms: Option<u64>,
}

#[derive(Deserialize)]
struct BeforeHalt {
    halt_row: Digest32,
    elapsed_ms: u64,
    received_wall_ms: Option<u64>,
    #[serde(default)]
    confirmed: bool,
}

/// The halts of one accord held here, as their one statement, and each read once at most.
struct Held<'a> {
    halts: &'a BTreeMap<RowId, Vec<u8>>,
    valid: &'a [GenesisPlacement],
    read: BTreeMap<RowId, Option<InvocationRow>>,
}

impl Held<'_> {
    /// The halt `id` as CIRISVerify reads it ([`a_holders_halt`]).
    fn halt(&mut self, id: &RowId) -> Option<&InvocationRow> {
        let (halts, valid) = (self.halts, self.valid);
        let read = || halts.get(id).and_then(|st| a_holders_halt(st, valid));
        self.read.entry(*id).or_insert_with(read).as_ref()
    }
}

/// The halts and lifecycle rows this node holds of one accord, presented to the kernel.
pub(crate) struct AccordHalts {
    lane: RootLane,
    /// The bundles in force for this node.
    in_force: Vec<RowId>,
    /// Which they are cannot be told for now ([`AccordLane::provisional`]).
    provisional: bool,
    /// Every key a held bundle seats as a holder.
    holders: BTreeSet<Key>,
    halts: Vec<HeldHalt<Id, Key>>,
    life: Vec<LifecycleRow<Id, Key>>,
    /// Halts the door of an earlier release judged and never let latch.
    owed: BTreeSet<RowId>,
    /// When this node first held each halt it has no note of.
    received: BTreeMap<RowId, u64>,
    /// The record as it was read.
    read: Option<String>,
    /// What is written down.
    pub(crate) notes: HaltNotes,
    /// Whether that is more than what was stored.
    pub(crate) wrote: bool,
}

/// The halt `statement` states, where CIRISVerify reads it as a holder's of a bundle among
/// `valid`, at the key it seats them at. Whether that bundle is in force is the kernel's.
pub(crate) fn a_holders_halt(
    statement: &[u8],
    valid: &[GenesisPlacement],
) -> Option<InvocationRow> {
    valid.iter().find_map(|p| {
        match verify_invocation_row(statement, &HaltRoster::from_placement(p)) {
            HaltReading::Valid(inv) => (inv.kind() == InvokeKind::Constitutional).then_some(inv),
            HaltReading::Waiting(_) | HaltReading::Refused(_) => None,
        }
    })
}

/// The key of a statement, as the kernel names keys.
fn key_of(statement: &[u8]) -> Option<Key> {
    statement_kid(statement).map(|kid| identity_ref(&kid))
}

/// Whether a lifecycle statement confirms or resumes, and the halt its `refs.target` names.
fn lifecycle_of(statement: &[u8]) -> Option<(Lifecycle, RowId)> {
    let (_, payload) = crate::federation::edition2::liveness::statement_parts(statement)?;
    let kind = payload.get_text("dimension").and_then(Value::as_text)?;
    let kind = match kind.strip_prefix("accord:lifecycle:")?.split(':').next()? {
        "confirmed" => Lifecycle::Confirmed,
        "active" => Lifecycle::Active,
        _ => return None,
    };
    let names = names_of(&payload).ok()?;
    Some((kind, single(&names, "target")?))
}

/// The statements this node holds of `family` about the accord, by row: one of each.
async fn rows_of<D>(
    dir: &D,
    family: &str,
    accord_root: &str,
) -> Result<BTreeMap<RowId, Vec<u8>>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut rows = BTreeMap::new();
    for st in dir.edition2_statements_about(family, accord_root).await? {
        if let Some(id) = RowId::of_statement(&st) {
            rows.entry(id).or_insert(st);
        }
    }
    Ok(rows)
}

/// The door of the accord rows counted this lifecycle row (`edition2::halt::put_lifecycle`).
async fn counted_at_the_door<D>(dir: &D, row: &RowId) -> Result<bool, Error>
where
    D: FederationDirectory + ?Sized,
{
    let known = dir.fold_state(row).await?;
    let known = known.is_some_and(|s| s.family == FAMILY_LIFECYCLE);
    Ok(known && dir.fold_held(row).await?.is_none())
}

/// The seconds the kernel counts in. Rounded down, so no halt lapses early.
fn secs(ms: u64) -> u64 {
    ms / 1000
}

pub(crate) fn root_error(e: RootError) -> Error {
    match e {
        RootError::Directory(e) => *e,
        e => Error::Backend(format!("accord halts: {e}")),
    }
}

impl AccordHalts {
    /// What this node holds of `accord_root`'s halts, with `offered`, a halt at its door that
    /// is not kept yet. `None`: no halt, and nothing written down of one. `asked` is a
    /// lifecycle row the caller wants the count of, whatever became of its halt.
    pub(crate) async fn held<D>(
        dir: &D,
        accord_root: &str,
        offered: Option<&[u8]>,
        asked: Option<&RowId>,
    ) -> Result<Option<Self>, Error>
    where
        D: FederationDirectory + ?Sized,
    {
        let mut rows = rows_of(dir, FAMILY_CONSTITUTIONAL, accord_root).await?;
        if let Some((id, st)) = offered.and_then(|st| Some((RowId::of_statement(st)?, st))) {
            rows.entry(id).or_insert_with(|| st.to_vec());
        }
        let stored = dir.get_halt_latch(accord_root).await?;
        if rows.is_empty() && stored.is_none() {
            return Ok(None);
        }
        let AccordLane {
            lane,
            valid,
            provisional,
        } = accord_lane(dir, accord_root).await.map_err(root_error)?;
        let fuse = lane.root().halt_fuse_secs(&lane.reader);
        let notes = HaltNotes::read(stored.as_deref(), fuse);
        let mut out = Self {
            holders: lane.holders_of_any(),
            in_force: lane.root().heads(&lane.reader).unwrap_or_default(),
            provisional,
            lane,
            halts: Vec::new(),
            life: Vec::new(),
            owed: BTreeSet::new(),
            received: BTreeMap::new(),
            read: stored,
            notes,
            wrote: false,
        };
        // One that latched here needs no second reading. Its signer decides nothing any more,
        // so it stands also where its row is gone.
        for NotedRow(id) in out.notes.latched.iter().map(|l| l.halt) {
            let signer = rows.get(&id).and_then(|st| key_of(st)).unwrap_or_default();
            out.halts.push(HeldHalt::new(id, signer));
        }
        let mut held = Held {
            halts: &rows,
            valid: &valid,
            read: BTreeMap::new(),
        };
        for (id, st) in &rows {
            if out.notes.of(id).is_some() {
                continue;
            }
            let (Some(signer), Some(_)) = (key_of(st), held.halt(id)) else {
                continue;
            };
            out.halts.push(HeldHalt::new(*id, signer));
            // The door of an earlier release judged it a holder's when it came. It stays a
            // halt, also where a later bundle no longer seats them.
            if dir.fold_state(id).await?.is_some() {
                out.owed.insert(*id);
            }
            if let Some(us) = dir.edition2_first_held_us(id).await.ok().flatten() {
                out.received
                    .extend(u64::try_from(us / 1000).ok().map(|ms| (*id, ms)));
            }
        }
        // What an earlier release saw count for a halt it kept.
        for l in &out.notes.latched {
            for kind in [Lifecycle::Confirmed, Lifecycle::Active] {
                out.life.extend(l.seen(kind).map(|ms| LifecycleRow {
                    id: l.halt.0,
                    kind,
                    halt: l.halt.0,
                    heads: Vec::new(),
                    voices: Vec::new(),
                    counted: Some(secs(ms)),
                }));
            }
        }
        for (id, st) in rows_of(dir, FAMILY_LIFECYCLE, accord_root).await? {
            let asked = asked == Some(&id);
            out.present_lifecycle(dir, id, &st, &mut held, asked)
                .await?;
        }
        out.present_times();
        Ok(Some(out))
    }

    /// Present one held lifecycle row, `statement` being one of its statements: as counted
    /// where this node once counted it, else with every key whose statement over it reads as a
    /// holder's of the bundle it names. One that names a halt or a bundle this node does not
    /// hold is no row to count yet.
    ///
    /// The row names one bundle. Where several are in force side by side and it names one of
    /// them, it is presented as naming each: it "is counted at each, and it counts only where it
    /// meets the majority at every one" (CC 4.2.1.3).
    ///
    /// Anybody can sign one, and the agents' act gate asks this before every act. So a row no
    /// holder of a held bundle signed is passed over unread, and so is one that can change
    /// nothing of its halt any more, unless it is `asked` about.
    async fn present_lifecycle<D>(
        &mut self,
        dir: &D,
        id: RowId,
        statement: &[u8],
        held: &mut Held<'_>,
        asked: bool,
    ) -> Result<(), Error>
    where
        D: FederationDirectory + ?Sized,
    {
        let (Some((kind, halt)), Some(head)) = (lifecycle_of(statement), named_head(statement))
        else {
            return Ok(());
        };
        let named = RowId(head);
        let heads = if self.in_force.contains(&named) {
            self.in_force.clone()
        } else {
            vec![named]
        };
        let mut counted = self.notes.counted.get(&NotedRow(id)).copied();
        let mut keys = Vec::new();
        if counted.is_none() {
            if self.is_settled(&halt, kind) && !asked {
                return Ok(());
            }
            let voices = dir.edition2_voices(&id).await?;
            let theirs: Vec<&Vec<u8>> = voices
                .iter()
                .filter(|v| key_of(v).is_some_and(|k| self.holders.contains(&k)))
                .collect();
            if theirs.is_empty() {
                return Ok(());
            }
            if counted_at_the_door(dir, &id).await? {
                // Counted by an earlier release, which wrote down when only with the halt.
                let ms = self.notes.of(&halt).and_then(|l| l.seen(kind)).unwrap_or(0);
                self.notes.counted.insert(NotedRow(id), ms);
                self.wrote = true;
                counted = Some(ms);
            } else {
                // Too late for its halt, or over a bundle that is not in force.
                let late = kind == Lifecycle::Confirmed
                    && self.notes.of(&halt).is_some_and(|l| l.left_ms() == 0);
                if (late || !self.in_force.contains(&named)) && !asked {
                    return Ok(());
                }
                let bundle = held.valid.iter().find(|p| p.object_id == head);
                let (Some(bundle), Some(halt)) = (bundle, held.halt(&halt)) else {
                    return Ok(());
                };
                let roster = HaltRoster::from_placement(bundle);
                keys = theirs
                    .into_iter()
                    .filter(|v| speaks_for(v, &roster, halt))
                    .filter_map(|v| key_of(v))
                    .collect();
            }
        }
        self.life.push(LifecycleRow {
            id,
            kind,
            halt,
            heads,
            voices: keys,
            counted: counted.map(secs),
        });
        Ok(())
    }

    /// Whether no further row of `kind` changes the halt `id`, which latched here: it is
    /// resumed, or, for a confirmation, confirmed.
    fn is_settled(&self, id: &RowId, kind: Lifecycle) -> bool {
        let has = |kind| {
            let of = |r: &&LifecycleRow<Id, Key>| r.halt == *id && r.kind == kind;
            self.life.iter().filter(of).any(|r| r.counted.is_some())
        };
        self.notes.of(id).is_some()
            && (has(Lifecycle::Active)
                || (kind == Lifecycle::Confirmed && has(Lifecycle::Confirmed)))
    }

    /// The latches, on the time counted so far.
    fn present_times(&mut self) {
        for h in &mut self.halts {
            h.latch = self.notes.of(&h.id).map(|l| Latch {
                elapsed: secs(l.elapsed_ms),
                fuse: l.fuse_secs,
            });
        }
    }

    /// Ask the kernel.
    fn ask<T>(&self, f: impl FnOnce(&Halts<'_, '_, PBundle, PGrant>) -> T) -> T {
        let root = self.lane.root();
        f(&Halts::new(
            &root,
            &self.lane.reader,
            &self.halts,
            &self.life,
        ))
    }

    /// **Bring the notes up to `at`.** First what is held and counts for the halts that stand,
    /// on the time they had: a confirmation held in time holds, though nobody asked until the
    /// fuse had run. (Every door that keeps an accord row or a bundle does this first, so what
    /// it keeps is never counted on an older time than it came at.) Then the time. Then the
    /// halts that latch now, from zero.
    ///
    /// While the node cannot tell which bundles are in force for it ([`AccordLane::provisional`]),
    /// nothing that ends a halt is final. A resumption that counts at the first bundle ends its
    /// halt for as long as that lasts, and is not written down: what counts once counts for
    /// good. And no time is counted; it is made up for once the node knows, after a
    /// confirmation held meanwhile has counted. A halt that latches is written down, and so is a
    /// confirmation, though the node may turn out to read another tip: a majority ends that halt
    /// as any other.
    pub(crate) fn settle(&mut self, at: MonotonicReading) {
        for (row, _) in self.ask(|h| h.record()).counted {
            let Some(l) = self.life.iter_mut().find(|l| l.id == row) else {
                continue;
            };
            if self.provisional && l.kind == Lifecycle::Active {
                continue;
            }
            let ms = self.notes.of(&l.halt).map_or(0, |n| n.elapsed_ms);
            l.counted = Some(secs(ms));
            self.notes.counted.insert(NotedRow(row), ms);
            self.wrote = true;
        }
        if !self.provisional {
            self.wrote |= self.notes.count_to(at);
        }
        self.present_times();
        let fuse = self.lane.root().halt_fuse_secs(&self.lane.reader);
        let waits =
            |id: &&RowId, h: &Halts<'_, '_, PBundle, PGrant>| h.state(id) == Some(HaltState::Waits);
        let mut latches: BTreeMap<RowId, u64> = self.ask(|h| {
            let owed = self.owed.iter().filter(|id| waits(id, h));
            owed.map(|id| (*id, fuse)).collect()
        });
        let now = self.ask(|h| h.record()).latches;
        latches.extend(now.into_iter().map(|(id, l)| (id, l.fuse)));
        for (id, fuse_secs) in latches {
            self.notes.latched.push(NotedHalt {
                halt: NotedRow(id),
                elapsed_ms: 0,
                fuse_secs,
                received_ms: self.received.get(&id).copied(),
                confirmed_ms: None,
                resumed_ms: None,
                seen: vec![NotedTime { at, elapsed_ms: 0 }],
            });
            self.wrote = true;
        }
        self.present_times();
    }

    /// What the halt `id` is here; `None` where it is not held, or is no holder's.
    fn state(&self, id: &RowId) -> Option<HaltState> {
        self.ask(|h| h.state(id))
    }

    /// Whether the halt `id` is one for this node: it stands, it stood, or it would latch now.
    /// Not where its signer holds no seat in force.
    pub(crate) fn takes(&self, id: &RowId) -> bool {
        self.owed.contains(id)
            || !matches!(
                self.state(id),
                None | Some(HaltState::Waits | HaltState::Unreached)
            )
    }

    /// What to write down: the notes, with what `stored` has beyond the record they were read
    /// from.
    pub(crate) fn to_store(&self, stored: Option<&str>) -> HaltNotes {
        let mut notes = self.notes.clone();
        if stored != self.read.as_deref() {
            let fuse = self.lane.root().halt_fuse_secs(&self.lane.reader);
            notes.merge(HaltNotes::read(stored, fuse));
        }
        notes
    }

    /// Whether the lifecycle row `id` counts, and that is written down.
    pub(crate) fn is_counted(&self, id: &RowId) -> bool {
        self.notes.counted.contains_key(&NotedRow(*id))
    }

    /// Why a lifecycle row is not counted here for a reason that no further voice over the same
    /// bundle need cure; `None` where the bundle it names is the one in force.
    pub(crate) fn why_not_counted(&self) -> Option<&'static str> {
        if self.provisional {
            Some("which bundles are in force for this node cannot be told yet")
        } else if self.in_force.len() > 1 {
            Some("several bundles are in force side by side, and it is short at one of them")
        } else {
            None
        }
    }

    /// **The halts that stand**, in the order they latched here: each with the milliseconds left
    /// of its fuse, `None` once it is confirmed. The agents may act only where there is none.
    pub(crate) fn standing(&self) -> Vec<(RowId, Option<u64>)> {
        let stand: BTreeMap<RowId, HaltState> = self.ask(|h| h.paused()).into_iter().collect();
        let of = |l: &NotedHalt| {
            let confirmed = matches!(stand.get(&l.halt.0)?, HaltState::Stands(None));
            Some((l.halt.0, (!confirmed).then(|| l.left_ms())))
        };
        self.notes.latched.iter().filter_map(of).collect()
    }
}

/// Whether `statement` is a lifecycle voice of a holder on `roster` about `halt`. One voice is
/// short of a count, and that is the count's to say.
fn speaks_for(statement: &[u8], roster: &HaltRoster, halt: &InvocationRow) -> bool {
    match verify_lifecycle_row(&[statement.to_vec()], roster, halt) {
        HaltReading::Valid(_) => true,
        HaltReading::Refused(HaltRefusal::CountUnmet { have, .. }) => have >= 1,
        HaltReading::Refused(_) | HaltReading::Waiting(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(boot: u8, ms: u64, elapsed_ms: u64) -> NotedTime {
        let boot = [boot; 16];
        let at = MonotonicReading {
            monotonic_ms: ms,
            boot,
        };
        NotedTime { at, elapsed_ms }
    }

    fn halt(id: u8, elapsed_ms: u64, seen: Vec<NotedTime>) -> NotedHalt {
        NotedHalt {
            halt: NotedRow(RowId([id; 32])),
            elapsed_ms,
            fuse_secs: 86_400,
            received_ms: None,
            confirmed_ms: None,
            resumed_ms: None,
            seen,
        }
    }

    /// A read loads the record. Meanwhile another task latches a halt, counts a row and counts
    /// the time on. The read then writes its own: nothing of the other's is lost.
    #[test]
    fn a_write_of_an_older_reading_loses_nothing() {
        let row = |n: u8| NotedRow(RowId([n; 32]));
        let mut read = HaltNotes {
            latched: vec![halt(1, 20, vec![at(1, 120, 20), at(2, 5, 0)])],
            counted: BTreeMap::from([(row(8), 7)]),
        };
        let stored = HaltNotes {
            latched: vec![
                halt(1, 90, vec![at(1, 110, 10), at(2, 95, 90)]),
                halt(2, 3, vec![at(2, 95, 3)]),
            ],
            counted: BTreeMap::from([(row(8), 9), (row(9), 90)]),
        };
        read.merge(stored);
        let first = &read.latched[0];
        assert_eq!(first.elapsed_ms, 90);
        assert_eq!(first.seen, [at(1, 120, 20), at(2, 95, 90)]);
        assert_eq!(read.latched[1], halt(2, 3, vec![at(2, 95, 3)]));
        assert_eq!(read.counted, BTreeMap::from([(row(8), 7), (row(9), 90)]));
    }
}
