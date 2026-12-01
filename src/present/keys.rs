//! The key lane: `key_end::KeyEndRow` for [`PRow`] and the key view the
//! store supplies to every count (`WIRE_MAP.md` section 7.5; `ADOPTING.md`,
//! the key-view row of the mapping table). Lane KEYS.
//!
//! This file maps wire members to accessors and assembles a
//! [`KeyReading`](super::k5::key_end::KeyReading) from values the caller
//! passes. It decides nothing: whether a row counts is the crate's
//! `key_end::counts_for`, over the crate's `Concluded`. A revocation reaches
//! a count only through the rows (the Constitution's 2026-11-29 ruling: a
//! revocation is never an admission refusal).

use super::k5::key_end::{EndRule, KeyEndRow, KeyReading, Record};
use super::k5::layers::Concluded;
use super::{Id, Key, Ms, PRow};
use ciris_verify_core::cde::Value;
use std::collections::BTreeSet;

/// The `refs` member a rotation names its predecessor's record under.
const REFS_TARGET: &str = "target";

/// A key record's own facts (`WIRE_MAP.md` 7.5 `record()`).
#[derive(Clone, Debug)]
pub struct RecordFacts {
    /// `sub`.
    pub key: Key,
    /// `asserted_at`, ms.
    pub from: Ms,
    /// `valid_until`, ms.
    pub until: Option<Ms>,
    /// A rotation: the old key (a [`KeyCtx`] input).
    pub succ_of: Option<Key>,
    /// A rotation: the old key's statement over the same payload, so the
    /// same `asserted_at`; present only where the old key is a voice.
    pub at_old: Option<Ms>,
    /// The key of every voice.
    pub sigs: Vec<Key>,
    /// Must, may or must not state an end (from `identity_type`).
    pub end: EndRule,
}

/// What the key lane reads off a row, derived once by [`derive`].
#[derive(Clone, Debug, Default)]
pub struct KeyFacts {
    /// `Some` for a `key:record` row.
    pub record: Option<RecordFacts>,
    /// `Some((asserted_at, the covering record's id))` for a statement.
    pub statement: Option<(Ms, Id)>,
    /// `Some((sub, revoked_after))` for a `key:revocation` row; an absent
    /// `revoked_after` is `Ms::MIN` (revoke-all, `WIRE_MAP.md` section 5).
    pub revocation: Option<(Key, Ms)>,
    /// The key a counted self-roster removal removes (a [`KeyCtx`] input).
    pub roster_end: Option<Key>,
    /// Every voice key but the presenting one (`signer`).
    pub cosigners: Vec<Key>,
}

/// What the store derives from OTHER rows, given to [`derive`] by the caller
/// (`WIRE_MAP.md` 7.5: each is **D** over other rows).
#[derive(Clone, Debug, Default)]
pub struct KeyCtx {
    /// The key of the record `refs.target` names (that key is another row's
    /// `sub`). ALWAYS supplied when the row has a `refs.target`; a caller that
    /// cannot resolve it does not present the row (it waits). [`derive`]
    /// compares it with the row's own key: equal is a renewal, different a
    /// rotation. Ignored where the row has no `refs.target`.
    pub predecessor_key: Option<Key>,
    /// A statement: the id of the key record of its signer's key whose
    /// `asserted_at`..`valid_until` covers its `asserted_at`. `Some` makes
    /// the row a statement; `None` makes it none. The caller MUST NOT present
    /// a statement row without supplying its cover: a row whose signing key
    /// has no covering record is never presented (the door holds it, Verify
    /// answers Waiting, and it is re-asked when a covering record lands). A
    /// cover that IS held but does not cover the instant is still presented
    /// (the crate concludes it false).
    pub cover: Option<Id>,
    /// A counted eviction by the person's self roster: the key it removes.
    /// Caller duty (r116): present it only for an id that is exactly one of
    /// `seat::self_roster_ends`; never computed here.
    pub roster_end: Option<Key>,
}

fn member<'p>(row: &'p PRow, name: &str) -> Option<&'p Value> {
    row.payload.as_ref().and_then(|p| p.get_text(name))
}

fn ms_member(row: &PRow, name: &str) -> Option<Ms> {
    member(row, name).and_then(Value::as_i64)
}

/// The text members of a set (a tagged or plain array) or one text.
fn texts(v: &Value) -> Vec<&str> {
    match v {
        Value::Tag(_, inner) => texts(inner),
        Value::Array(a) => a.iter().filter_map(Value::as_text).collect(),
        Value::Text(t) => vec![t.as_str()],
        _ => Vec::new(),
    }
}

/// `end` from `identity_type` and `room` (`WIRE_MAP.md` 7.5).
fn end_rule(row: &PRow) -> EndRule {
    let ty = member(row, "identity_type").map(texts).unwrap_or_default();
    let has = |w: &str| ty.contains(&w);
    if has("user") || has("accord_holder") {
        EndRule::Forbidden
    } else if (has("node") || has("agent")) && !carries_room(row) {
        EndRule::Required
    } else {
        EndRule::Optional
    }
}

fn carries_room(row: &PRow) -> bool {
    member(row, "room").is_some_and(|v| !matches!(v, Value::Null))
}

/// Why a row cannot be presented to the key lane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyDeriveError {
    /// A `key:record` has a `refs.target` but the context gave no
    /// predecessor key: it would be mistaken for a first record. The row
    /// is not presented; it waits.
    UnresolvedTarget,
}

/// Fill [`PRow::key`] from the row's own bytes and the caller's context.
/// Three record shapes by the RESOLVED target: no target, a first record;
/// the target's key equals `sub`, a renewal (`succ_of`, `at_old` none); it
/// differs, a rotation (`succ_of` the old key, `at_old` set where the old
/// key is a voice).
pub fn derive(row: &mut PRow, ctx: &KeyCtx) -> Result<(), KeyDeriveError> {
    let mut f = KeyFacts::default();
    let sigs: Vec<Key> = row.voices.iter().map(|v| v.key.clone()).collect();
    f.cosigners = sigs.iter().filter(|k| **k != row.signer).cloned().collect();
    f.statement = ctx.cover.map(|c| (row.asserted_at_ms, c));
    f.roster_end = ctx.roster_end.clone();
    if row.family == "key:record" {
        let rotation = row.refs.iter().any(|n| n.role == REFS_TARGET);
        let succ_of = if rotation {
            match &ctx.predecessor_key {
                None => return Err(KeyDeriveError::UnresolvedTarget),
                Some(old) if *old == row.sub => None,
                Some(old) => Some(old.clone()),
            }
        } else {
            None
        };
        let at_old = succ_of
            .as_ref()
            .filter(|old| sigs.contains(old))
            .map(|_| row.asserted_at_ms);
        f.record = Some(RecordFacts {
            key: row.sub.clone(),
            from: row.asserted_at_ms,
            until: ms_member(row, "valid_until"),
            succ_of,
            at_old,
            sigs,
            end: end_rule(row),
        });
    } else if row.family == "key:revocation" {
        let after = ms_member(row, "revoked_after").unwrap_or(Ms::MIN);
        f.revocation = Some((row.sub.clone(), after));
    }
    row.key = f;
    Ok(())
}

impl KeyEndRow for PRow {
    type T = Ms;
    fn record(&self) -> Option<Record<'_, Key, Ms>> {
        self.key.record.as_ref().map(|r| Record {
            key: &r.key,
            from: r.from,
            until: r.until,
            succ_of: r.succ_of.as_ref(),
            at_old: r.at_old,
            sigs: &r.sigs,
            end: r.end,
        })
    }
    fn statement(&self) -> Option<(Ms, &Id)> {
        self.key.statement.as_ref().map(|(t, c)| (*t, c))
    }
    fn revocation(&self) -> Option<(&Key, Ms)> {
        self.key.revocation.as_ref().map(|(k, t)| (k, *t))
    }
    /// Every row's signed instant (`WIRE_MAP.md` 7.5 `instant()`).
    fn instant(&self) -> Option<Ms> {
        Some(self.asserted_at_ms)
    }
    fn roster_end(&self) -> Option<&Key> {
        self.key.roster_end.as_ref()
    }
    fn cosigned_by(&self) -> &[Key] {
        &self.key.cosigners
    }
}

/// Assemble the crate's key view from values the caller supplies; nothing is
/// decided here. `c` is one `Concluded` of the key lane and the seat rows in
/// the store's one causal order (`key_end::conclude_rule_with_seat` for the
/// key lane's rows). `roster` MUST be exactly `seat::self_roster_ends` over
/// the rows as they concluded with no key view; `final_` is
/// `seat::final_by_ack` over the same; `reader` is the reader's own key.
pub fn key_reading<'c, 'a>(
    c: &'c Concluded<'a, PRow>,
    reader: Option<Key>,
    final_: BTreeSet<Id>,
    roster: BTreeSet<Id>,
) -> KeyReading<'c, 'a, PRow> {
    KeyReading {
        c,
        reader,
        final_,
        roster,
    }
}
