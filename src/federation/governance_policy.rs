//! v60.0.0 (S6v; CC 4.5.13 `CLM-governance-policy-table`, CC 4.2.1.1
//! `CLM-policy-corridor`; CIRISPersist#1100, CIRISConstitution#180) — **the
//! two-path policy table as runtime data, and the corridor at admission.**
//!
//! CC publishes the policy every window-opening door runs as one table
//! (`manifests/governance_policy.json`, vendored at the `v1.0-rc9` tag in
//! [`cc_manifests`](super::namespace::cc_manifests)): per family the five
//! numbers (enact, cancel, floor, window, irreversible) over a named standing
//! set, what CANCEL runs over, what the window's close does, and which
//! corridor the row lives in. A two-path door no longer spells its policy: it
//! asks [`PolicyTable::admit`] for its family's row, which builds the
//! [`TwoPathPolicy`] from the row and runs the corridor over it, and the door
//! refuses with [`Error::GovernancePolicyRefused`] when the row is outside
//! its corridor (or unreadable). The self-roster door
//! ([`super::self_roster::policy`]) is the first: its policy is the table's
//! `self_roster_add` / `self_roster_evict` rows.
//!
//! **The corridor, as CC checks the table** (`tools/build_governance_policy.py`
//! `check_corridor` at the tag, ported): a community row with a reverse path
//! is checked with [`TwoPathPolicy::check_corridor`] (`PolicyCorridor.lean`
//! `inCorridor`) at the bases 6, 7, 10 and the expected-active base of a
//! 10 000-member community (CC checks the fraction alone from base 6 up: at 3
//! the count minimum lifts a tiny community's floor and cancel); a
//! forward-only community row must not enact on one voice, must enact on at
//! least half, and must keep its window floor, at 3, 6, 7, 10 and that base; a
//! self row is checked in its own corridor (no floor clause,
//! [`FloorClass::SameIdentity`]) at three keys with the 24 h floor. A row's
//! window floor is its class's: `content_24h` → 86 400 s, irreversible →
//! 604 800 s, anything else → `standing_72h` 259 200 s.
//!
//! **What is not built.** Only [`Base::StandingRoster`] is built: a
//! community row's `active` base (the provisional expected-active law, #180
//! item 2) resolves only over a base count a caller supplies (the vectors);
//! [`PolicyTable::admit`] refuses such a row for a door
//! (`base_not_built`). The `mirror` and `cosigned` rows (moderation's
//! fallback, the halt's fuse, the custodian replacement) are recorded under
//! their own rules and are not two-path policies (`not_two_path`).

use std::collections::BTreeMap;
use std::sync::OnceLock;

use super::namespace::cc_manifests;
use super::two_path::{
    AtWindow, Base, CancelOver, Cmp, CorridorRefusal, FloorClass, SilenceRule, Threshold,
    TwoPathPolicy,
};
use super::Error;

/// The table's `kind` for a row the generic two-path machine decides.
pub const KIND_TWO_PATH: &str = "two_path";
/// The community corridor.
pub const CORRIDOR_COMMUNITY: &str = "community";
/// The self corridor (one person's own keys).
pub const CORRIDOR_SELF: &str = "self";
/// The self roster's two rows.
pub const FAMILY_SELF_ROSTER_ADD: &str = "self_roster_add";
/// See [`FAMILY_SELF_ROSTER_ADD`].
pub const FAMILY_SELF_ROSTER_EVICT: &str = "self_roster_evict";

/// The bases CC checks a reverse-path community row at, beside the
/// expected-active base of [`EXPECTED_ACTIVE_PROBE_N`] members.
pub const COMMUNITY_CORRIDOR_BASES: [usize; 3] = [6, 7, 10];
/// The bases CC checks a forward-only community row at (beside the same
/// expected-active base).
pub const FORWARD_ONLY_BASES: [usize; 4] = [3, 6, 7, 10];
/// The community size whose expected-active base CC checks (base 344 under
/// the table's provisional law).
pub const EXPECTED_ACTIVE_PROBE_N: usize = 10_000;
/// The roster size CC checks a self row's own corridor at.
pub const SELF_CORRIDOR_BASE: usize = 3;

/// Why a door refused to decide under its family's policy row. Stable
/// snake_case tokens; APPEND-ONLY. A corridor refusal carries the
/// [`CorridorRefusal`] token itself.
pub mod refusal {
    /// The table has no row for the family the door asked for.
    pub const ROW_MISSING: &str = "policy_row_missing";
    /// The row is not a two-path policy (a `mirror` or `cosigned` row).
    pub const NOT_TWO_PATH: &str = "policy_not_two_path";
    /// A member of the row is in a form persist does not read (an unknown
    /// threshold phrase, an unknown `cancel_over` / `at_window` / corridor,
    /// a window that is not its class's, a zero denominator).
    pub const ROW_UNREADABLE: &str = "policy_row_unreadable";
    /// The row's base is not built (the expected-active law, #180 item 2).
    pub const BASE_NOT_BUILT: &str = "policy_base_not_built";
    /// Two rows one door decides under as one policy disagree.
    pub const ROWS_DISAGREE: &str = "policy_rows_disagree";
}

/// The table's `_meta`.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct TableMeta {
    /// CC's hash over the rows (the vectors carry it too).
    pub policy_sha256: String,
    /// The CC section (`4.5.13`).
    pub cc_section: String,
}

/// The table's provisional base law (`base(N) = N if N <= k else max(min,
/// k + (N - k) // tail)`).
#[derive(Debug, Clone, Copy, serde::Deserialize)]
pub struct BaseLaw {
    /// The small-community size at or below which every member counts.
    pub k: usize,
    /// One in `tail` members beyond `k` counts.
    pub tail: usize,
    /// The floor the base never falls below.
    pub min: usize,
}

impl BaseLaw {
    /// The expected-active base of an `n`-member community.
    #[must_use]
    pub fn expected_active(self, n: usize) -> usize {
        if n <= self.k {
            n
        } else {
            (self.k + (n - self.k) / self.tail.max(1)).max(self.min)
        }
    }
}

/// One row of the table, as CC writes it. The threshold members are raw:
/// a `{num, den}` object, `null`, or one of the phrases
/// [`PolicyTable::policy_of`] reads.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct PolicyRow {
    /// The door family (`self_roster_add`, `default_content`, …).
    pub family: String,
    /// `two_path`, `mirror` or `cosigned`.
    pub kind: String,
    /// `standing` or `active`.
    pub base: String,
    /// ENACT.
    pub enact: serde_json::Value,
    /// CANCEL.
    pub cancel: serde_json::Value,
    /// FLOOR.
    pub floor: serde_json::Value,
    /// `base`, `others`, or `—` (no cancel).
    pub cancel_over: String,
    /// `cancelled`, `stay_open`, `lapsed`, `tallied`, `—`.
    pub at_window: String,
    /// The window, in seconds.
    pub window_secs: i64,
    /// The window's sensitivity class (a key of `window_classes`).
    pub window_class: String,
    /// No instant landing.
    pub irreversible: bool,
    /// The door has a reverse path.
    pub reverse_path: bool,
    /// `community`, `self`, `role`, `halt`, `cosign`.
    pub corridor: String,
    /// v62.0.0 (CC rc20) — the row's `counted` cells (`count_set`, `voice`,
    /// `counted_at`, `voices`, `target_silent`, `changes_set`,
    /// `target_voice`), each `{value, cc_ref?}`. Absent before rc20 (null).
    #[serde(default)]
    pub counted: serde_json::Value,
}

impl PolicyRow {
    /// v62.0.0 (CC rc20, 4.5.13) — the row's `target_voice` cell is `yes`:
    /// the target's own row naming the act is one of the voices counted,
    /// though the target is not in the count set (`community_invite`).
    #[must_use]
    pub fn target_voice(&self) -> bool {
        self.counted["target_voice"]["value"] == "yes"
    }
}

/// The vendored table (CC 4.5.13).
#[derive(Debug, Clone, serde::Deserialize)]
pub struct PolicyTable {
    /// The pin and section.
    #[serde(rename = "_meta")]
    pub meta: TableMeta,
    /// One row per door family.
    pub families: Vec<PolicyRow>,
    /// The count minimum per corridor (`community` 2, `self` 1).
    pub min_count: BTreeMap<String, usize>,
    /// Window class → seconds.
    pub window_classes: BTreeMap<String, i64>,
    /// The provisional base law.
    pub base_law: BaseLaw,
}

/// What the table does not say and a door does: the silence condition and
/// the one-open rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DoorRule {
    /// The target-silence condition.
    pub silence: SilenceRule,
    /// A proposer holds at most one open proposal.
    pub one_open_per_proposer: bool,
    /// At most one open proposal of a kind names a target.
    pub one_open_per_target: bool,
}

impl DoorRule {
    /// The self-roster door's rule (CC 3.3.6.3): an eviction's target silent
    /// all window; one open proposal per proposer and per target.
    pub const SELF_ROSTER: Self = Self {
        silence: SilenceRule::EvictOnly,
        one_open_per_proposer: true,
        one_open_per_target: true,
    };
}

fn refused(family: &str, reason: &'static str) -> Error {
    Error::GovernancePolicyRefused {
        family: family.to_owned(),
        reason,
    }
}

/// `{num, den}` with a non-zero denominator.
fn fraction(v: &serde_json::Value, cmp: Cmp) -> Option<Threshold> {
    let num = u32::try_from(v.get("num")?.as_u64()?).ok()?;
    let den = u32::try_from(v.get("den")?.as_u64()?).ok()?;
    (den > 0).then_some(Threshold::Fraction { num, den, cmp })
}

/// The CANCEL phrase of a self row ("more than 1/2 of the others (strict
/// majority)").
const CANCEL_STRICT_MAJORITY_OF_OTHERS: &str = "more than 1/2 of the others (strict majority)";
/// The FLOOR phrase of a self row: one key.
const FLOOR_ONE_VOTER: &str = "one_voter";

impl PolicyTable {
    /// Parse a table (the vendored one is [`table`]).
    ///
    /// # Errors
    ///
    /// [`Error::GovernancePolicyRefused`] (`policy_row_unreadable`, family
    /// `*`) when the bytes are not a table.
    pub fn parse(json: &str) -> Result<Self, Error> {
        serde_json::from_str(json).map_err(|_| refused("*", refusal::ROW_UNREADABLE))
    }

    /// The row for `family`.
    ///
    /// # Errors
    ///
    /// `policy_row_missing`.
    pub fn row(&self, family: &str) -> Result<&PolicyRow, Error> {
        self.families
            .iter()
            .find(|r| r.family == family)
            .ok_or_else(|| refused(family, refusal::ROW_MISSING))
    }

    /// A row's count-minimum class: [`FloorClass::SameIdentity`] for the self
    /// corridor, [`FloorClass::Voters`] for a community; the table's own
    /// `min_count` must say the same number.
    fn floor_class(&self, row: &PolicyRow) -> Result<FloorClass, Error> {
        let class = match row.corridor.as_str() {
            CORRIDOR_SELF => FloorClass::SameIdentity,
            CORRIDOR_COMMUNITY => FloorClass::Voters,
            _ => return Err(refused(&row.family, refusal::ROW_UNREADABLE)),
        };
        if self.min_count.get(&row.corridor) != Some(&class.min_count()) {
            return Err(refused(&row.family, refusal::ROW_UNREADABLE));
        }
        Ok(class)
    }

    /// **The row as a [`TwoPathPolicy`]**, with the door's own rule. No
    /// corridor: [`Self::admit`] is the door's call. The base is
    /// [`Base::StandingRoster`] whatever the row names; a caller deciding an
    /// `active` row supplies the base count ([`TwoPathPolicy::resolve_over`]).
    ///
    /// # Errors
    ///
    /// `policy_not_two_path`, or `policy_row_unreadable` for a member in a
    /// form persist does not read or a window that is not its class's.
    pub fn policy_of(&self, row: &PolicyRow, door: DoorRule) -> Result<TwoPathPolicy, Error> {
        let bad = || refused(&row.family, refusal::ROW_UNREADABLE);
        if row.kind != KIND_TWO_PATH {
            return Err(refused(&row.family, refusal::NOT_TWO_PATH));
        }
        if self.window_classes.get(&row.window_class) != Some(&row.window_secs) {
            return Err(bad());
        }
        let floor_class = self.floor_class(row)?;
        let enact = fraction(&row.enact, Cmp::MoreThan).ok_or_else(bad)?;
        let cancel = match &row.cancel {
            serde_json::Value::Null => None,
            serde_json::Value::String(s) if s == CANCEL_STRICT_MAJORITY_OF_OTHERS => {
                Some(Threshold::StrictMajority)
            }
            v => Some(fraction(v, Cmp::AtLeast).ok_or_else(bad)?),
        };
        let floor = match &row.floor {
            serde_json::Value::Null => None,
            serde_json::Value::String(s) if s == FLOOR_ONE_VOTER => Some(Threshold::Fraction {
                num: 0,
                den: 1,
                cmp: Cmp::AtLeast,
            }),
            v => Some(fraction(v, Cmp::AtLeast).ok_or_else(bad)?),
        };
        let cancel_over = match (row.cancel_over.as_str(), cancel.is_some()) {
            ("base", true) => CancelOver::Base,
            ("others", true) => CancelOver::Others,
            // A row with no cancel names no denominator for it.
            (_, false) => CancelOver::Base,
            _ => return Err(bad()),
        };
        let at_window = match row.at_window.as_str() {
            "cancelled" => AtWindow::Cancel,
            "stay_open" => AtWindow::StayOpen,
            _ => return Err(bad()),
        };
        Ok(TwoPathPolicy {
            base: Base::StandingRoster,
            enact,
            cancel,
            cancel_over,
            floor,
            floor_class,
            reverse_path: row.reverse_path,
            at_window,
            irreversible: row.irreversible,
            window_secs: row.window_secs,
            silence: door.silence,
            one_open_per_proposer: door.one_open_per_proposer,
            one_open_per_target: door.one_open_per_target,
        })
    }

    /// A row's window floor, by its class (CC's `check_corridor`).
    fn window_floor(&self, row: &PolicyRow) -> Result<i64, Error> {
        let class = if row.irreversible {
            "irreversible_7d"
        } else if row.window_class == "content_24h" {
            "content_24h"
        } else {
            "standing_72h"
        };
        self.window_classes
            .get(class)
            .copied()
            .ok_or_else(|| refused(&row.family, refusal::ROW_UNREADABLE))
    }

    /// **The corridor over a row**, as CC checks the table (module doc): the
    /// first clause that fails, at the first base it fails at.
    ///
    /// # Errors
    ///
    /// The [`CorridorRefusal`]; `policy_row_unreadable` for a row whose
    /// corridor or window class persist does not read.
    pub fn check_corridor(
        &self,
        row: &PolicyRow,
        policy: &TwoPathPolicy,
    ) -> Result<Result<(), CorridorRefusal>, Error> {
        match row.corridor.as_str() {
            CORRIDOR_SELF => Ok(policy.check_corridor(
                SELF_CORRIDOR_BASE,
                self.window_classes
                    .get("ruled_24h")
                    .copied()
                    .ok_or_else(|| refused(&row.family, refusal::ROW_UNREADABLE))?,
            )),
            CORRIDOR_COMMUNITY => {
                let floor = self.window_floor(row)?;
                let probe = self.base_law.expected_active(EXPECTED_ACTIVE_PROBE_N);
                if policy.reverse_path {
                    for base in COMMUNITY_CORRIDOR_BASES.into_iter().chain([probe]) {
                        if let Err(r) = policy.check_corridor(base, floor) {
                            return Ok(Err(r));
                        }
                    }
                    return Ok(Ok(()));
                }
                for base in FORWARD_ONLY_BASES.into_iter().chain([probe]) {
                    if policy.enact.votes(base) <= 1 {
                        return Ok(Err(CorridorRefusal::EnactBySingleVoter));
                    }
                    if let Threshold::Fraction { num, den, .. } = policy.enact {
                        if 2 * num < den {
                            return Ok(Err(CorridorRefusal::EnactBelowStrictMajority));
                        }
                    }
                    if policy.window_secs < floor {
                        return Ok(Err(CorridorRefusal::WindowBelowFloor));
                    }
                }
                Ok(Ok(()))
            }
            _ => Err(refused(&row.family, refusal::ROW_UNREADABLE)),
        }
    }

    /// **THE door's call**: the policy a door decides `family` under — the
    /// row, built, with its base built, inside its corridor.
    ///
    /// # Errors
    ///
    /// [`Error::GovernancePolicyRefused`]: the corridor token, or one of
    /// [`refusal`]'s.
    pub fn admit(&self, family: &str, door: DoorRule) -> Result<TwoPathPolicy, Error> {
        let row = self.row(family)?;
        let policy = self.policy_of(row, door)?;
        if row.base != "standing" {
            return Err(refused(family, refusal::BASE_NOT_BUILT));
        }
        self.check_corridor(row, &policy)?
            .map_err(|r| refused(family, r.as_str()))?;
        Ok(policy)
    }

    /// **The self roster's policy** (CC 3.3.6.3): its two rows admitted, and
    /// one policy, since one decision orders a self's additions and evictions
    /// together.
    ///
    /// # Errors
    ///
    /// As [`Self::admit`], or `policy_rows_disagree`.
    pub fn self_roster(&self) -> Result<TwoPathPolicy, Error> {
        let add = self.admit(FAMILY_SELF_ROSTER_ADD, DoorRule::SELF_ROSTER)?;
        let evict = self.admit(FAMILY_SELF_ROSTER_EVICT, DoorRule::SELF_ROSTER)?;
        if add != evict {
            return Err(refused(FAMILY_SELF_ROSTER_EVICT, refusal::ROWS_DISAGREE));
        }
        Ok(add)
    }
}

/// The vendored table, parsed once.
///
/// # Errors
///
/// `policy_row_unreadable` when the compiled-in bytes are not a table (a
/// re-vendor that changed the shape; I1303 holds it).
pub fn table() -> Result<&'static PolicyTable, Error> {
    #[cfg(test)]
    if let Some(t) = test_table::get() {
        return Ok(t);
    }
    static TABLE: OnceLock<Option<PolicyTable>> = OnceLock::new();
    TABLE
        .get_or_init(|| PolicyTable::parse(cc_manifests::GOVERNANCE_POLICY_JSON).ok())
        .as_ref()
        .ok_or_else(|| refused("*", refusal::ROW_UNREADABLE))
}

/// The test seam: a door reads this table instead of the vendored one on
/// the current thread (the purge clock's precedent). Test builds only.
#[cfg(test)]
pub(crate) mod test_table {
    use super::PolicyTable;
    use std::cell::Cell;

    thread_local! {
        static TABLE: Cell<Option<&'static PolicyTable>> = const { Cell::new(None) };
    }

    /// Read `table` on this thread (`None`: the vendored one). The table is
    /// leaked: a test's lifetime.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    pub(crate) fn set(table: Option<PolicyTable>) {
        let leaked = table.map(|t| &*Box::leak(Box::new(t)));
        TABLE.with(|c| c.set(leaked));
    }

    pub(super) fn get() -> Option<&'static PolicyTable> {
        TABLE.with(Cell::get)
    }
}

#[cfg(test)]
mod tests {
    //! **I1303–I1306** — the vendored table, read as runtime data, and the
    //! corridor as CC checks it.
    use super::*;

    fn vendored() -> PolicyTable {
        PolicyTable::parse(cc_manifests::GOVERNANCE_POLICY_JSON).expect("the vendored table")
    }

    fn with_row(family: &str, f: impl Fn(&mut serde_json::Value)) -> PolicyTable {
        let mut v: serde_json::Value =
            serde_json::from_str(cc_manifests::GOVERNANCE_POLICY_JSON).expect("json");
        let row = v["families"]
            .as_array_mut()
            .expect("families")
            .iter_mut()
            .find(|r| r["family"] == family)
            .expect("row");
        f(row);
        PolicyTable::parse(&v.to_string()).expect("table")
    }

    /// A mutation of one table row.
    type Mutate = dyn Fn(&mut serde_json::Value);

    /// v62.0.0 (CC rc20) — `community_remove` became a `cosigned` row (its
    /// enact is the room's `protocol`), so the table carries no forward-only
    /// two-path row any more. The forward-only corridor probes read it back as
    /// the rc18 row it was (two-path, enact 2/3, no cancel, no floor), so the
    /// forward-only corridor arm stays witnessed.
    fn as_forward_only_two_path(r: &mut serde_json::Value) {
        r["kind"] = "two_path".into();
        r["enact"] = serde_json::json!({"num": 2, "den": 3});
    }

    fn reason(e: Error) -> &'static str {
        match e {
            Error::GovernancePolicyRefused { reason, .. } => reason,
            other => panic!("expected a policy refusal, got {other:?}"),
        }
    }
}
