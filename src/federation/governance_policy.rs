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

#[cfg(test)]
mod policy_witnesses {
    //! Witnesses of the table's readers: the base law, the `counted` cells,
    //! the window floor, the corridor over a row, and the door's call.
    use super::*;
    use crate::federation::two_path::CorridorRefusal;

    fn vendored() -> PolicyTable {
        PolicyTable::parse(cc_manifests::GOVERNANCE_POLICY_JSON).expect("the vendored table")
    }

    fn edited(f: impl Fn(&mut serde_json::Value)) -> PolicyTable {
        let mut v: serde_json::Value =
            serde_json::from_str(cc_manifests::GOVERNANCE_POLICY_JSON).expect("json");
        f(&mut v);
        PolicyTable::parse(&v.to_string()).expect("table")
    }

    fn edit_row(family: &'static str, f: impl Fn(&mut serde_json::Value)) -> PolicyTable {
        edited(|v| {
            let row = v["families"]
                .as_array_mut()
                .expect("families")
                .iter_mut()
                .find(|r| r["family"] == family)
                .expect("row");
            f(row);
        })
    }

    /// The vendored table with the two self rows' `at_window` set to a form
    /// the reader reads (`cancelled`), then `f` applied to the table.
    fn self_readable(f: impl Fn(&mut serde_json::Value)) -> PolicyTable {
        edited(|v| {
            for r in v["families"].as_array_mut().expect("families") {
                if r["family"] == FAMILY_SELF_ROSTER_ADD || r["family"] == FAMILY_SELF_ROSTER_EVICT
                {
                    r["at_window"] = "cancelled".into();
                }
            }
            f(v);
        })
    }

    fn reason_of<T: std::fmt::Debug>(r: Result<T, Error>) -> &'static str {
        match r {
            Err(Error::GovernancePolicyRefused { reason, .. }) => reason,
            other => panic!("expected a policy refusal, got {other:?}"),
        }
    }

    #[test]
    fn the_base_law_counts_every_member_up_to_k_and_a_tail_beyond_it() {
        let law = BaseLaw {
            k: 4,
            tail: 3,
            min: 2,
        };
        assert_eq!(law.expected_active(0), 0);
        assert_eq!(law.expected_active(3), 3);
        assert_eq!(law.expected_active(4), 4, "k itself counts whole");
        assert_eq!(law.expected_active(5), 4, "one in three beyond k");
        assert_eq!(law.expected_active(10), 6);
        let floored = BaseLaw {
            k: 4,
            tail: 3,
            min: 9,
        };
        assert_eq!(floored.expected_active(10), 9, "never below min");
        assert_eq!(
            floored.expected_active(3),
            3,
            "min does not lift a small community"
        );
        let zero_tail = BaseLaw {
            k: 4,
            tail: 0,
            min: 2,
        };
        assert_eq!(
            zero_tail.expected_active(10),
            10,
            "a zero tail reads as one"
        );
        // The vendored provisional law (k 12, tail 30, min 3).
        assert_eq!(
            vendored().base_law.expected_active(EXPECTED_ACTIVE_PROBE_N),
            344
        );
    }

    #[test]
    fn only_a_yes_target_voice_cell_counts_the_target() {
        let t = vendored();
        assert!(t.row("community_invite").unwrap().target_voice());
        assert!(!t.row("default_content").unwrap().target_voice());
        let mut bare = t.row("default_content").unwrap().clone();
        bare.counted = serde_json::Value::Null;
        assert!(!bare.target_voice());
    }

    #[test]
    fn a_rows_window_floor_is_its_classes() {
        let t = vendored();
        assert_eq!(
            t.window_floor(t.row("default_irreversible").unwrap())
                .unwrap(),
            604_800
        );
        assert_eq!(
            t.window_floor(t.row("default_content").unwrap()).unwrap(),
            86_400
        );
        assert_eq!(
            t.window_floor(t.row("default_standing").unwrap()).unwrap(),
            259_200
        );
        let no_class = edited(|v| {
            v["window_classes"]
                .as_object_mut()
                .unwrap()
                .remove("standing_72h");
        });
        assert_eq!(
            reason_of(no_class.window_floor(no_class.row("default_standing").unwrap())),
            refusal::ROW_UNREADABLE
        );
    }

    fn policy(enact: Threshold, window_secs: i64, reverse_path: bool) -> TwoPathPolicy {
        use crate::federation::two_path::{AtWindow, Base, CancelOver, FloorClass, SilenceRule};
        TwoPathPolicy {
            base: Base::StandingRoster,
            enact,
            cancel: Some(Threshold::Fraction {
                num: 1,
                den: 3,
                cmp: Cmp::AtLeast,
            }),
            cancel_over: CancelOver::Base,
            floor: Some(Threshold::Fraction {
                num: 1,
                den: 3,
                cmp: Cmp::AtLeast,
            }),
            floor_class: FloorClass::Voters,
            reverse_path,
            at_window: AtWindow::Cancel,
            irreversible: false,
            window_secs,
            silence: SilenceRule::EvictOnly,
            one_open_per_proposer: false,
            one_open_per_target: false,
        }
    }

    use crate::federation::two_path::Cmp;

    fn frac(num: u32, den: u32, cmp: Cmp) -> Threshold {
        Threshold::Fraction { num, den, cmp }
    }

    #[test]
    fn a_forward_only_row_is_checked_at_every_base_for_its_enact_and_window() {
        let t = vendored();
        // A standing-class community row (window floor 259_200).
        let row = t.row("default_standing").unwrap();
        let ok = |p: &TwoPathPolicy| t.check_corridor(row, p).expect("a readable row");

        let good = policy(frac(2, 3, Cmp::MoreThan), 259_200, false);
        assert_eq!(ok(&good), Ok(()), "enact 2/3 at the floor window");
        assert_eq!(
            ok(&policy(frac(2, 3, Cmp::MoreThan), 400_000, false)),
            Ok(())
        );
        assert_eq!(
            ok(&policy(frac(2, 3, Cmp::MoreThan), 259_199, false)),
            Err(CorridorRefusal::WindowBelowFloor)
        );
        assert_eq!(
            ok(&policy(frac(1, 3, Cmp::AtLeast), 259_200, false)),
            Err(CorridorRefusal::EnactBySingleVoter),
            "one voter enacts at base 3"
        );
        assert_eq!(
            ok(&policy(frac(1, 3, Cmp::MoreThan), 259_200, false)),
            Err(CorridorRefusal::EnactBelowStrictMajority)
        );
        assert_eq!(
            ok(&policy(frac(1, 2, Cmp::MoreThan), 259_200, false)),
            Ok(()),
            "exactly half over the base is a strict majority of votes"
        );
    }

    #[test]
    fn a_reverse_path_row_is_checked_by_the_policys_own_corridor_at_each_base() {
        let t = vendored();
        let row = t.row("default_standing").unwrap();
        let good = policy(frac(2, 3, Cmp::MoreThan), 259_200, true);
        assert_eq!(t.check_corridor(row, &good).unwrap(), Ok(()));
        let short = policy(frac(2, 3, Cmp::MoreThan), 10, true);
        assert_eq!(
            t.check_corridor(row, &short).unwrap(),
            Err(CorridorRefusal::WindowBelowFloor)
        );
    }

    #[test]
    fn a_self_row_is_checked_over_the_roster_of_three_and_the_ruled_window() {
        let t = self_readable(|_| {});
        let row = t.row("self_roster_add").unwrap();
        let p = t.policy_of(row, DoorRule::SELF_ROSTER).unwrap();
        assert_eq!(t.check_corridor(row, &p).unwrap(), Ok(()));
        let mut short = p;
        short.window_secs = 10;
        assert_eq!(
            t.check_corridor(row, &short).unwrap(),
            Err(CorridorRefusal::WindowBelowFloor),
            "the self corridor's window is ruled_24h"
        );
        let no_ruled = self_readable(|v| {
            v["window_classes"]
                .as_object_mut()
                .unwrap()
                .remove("ruled_24h");
        });
        let row = no_ruled.row("self_roster_add").unwrap();
        // The window class is gone, so the row is not even read as a policy.
        assert_eq!(
            reason_of(no_ruled.policy_of(row, DoorRule::SELF_ROSTER)),
            refusal::ROW_UNREADABLE
        );
    }

    #[test]
    fn a_row_in_no_corridor_the_table_reads_is_unreadable() {
        let t = vendored();
        let mut row = t.row("default_standing").unwrap().clone();
        let p = policy(frac(2, 3, Cmp::MoreThan), 259_200, true);
        row.corridor = "role".into();
        assert_eq!(
            reason_of(t.check_corridor(&row, &p)),
            refusal::ROW_UNREADABLE
        );
        let mut self_row = t.row("self_roster_add").unwrap().clone();
        let no_ruled = edited(|v| {
            v["window_classes"]
                .as_object_mut()
                .unwrap()
                .remove("ruled_24h");
        });
        self_row.corridor = CORRIDOR_SELF.into();
        assert_eq!(
            reason_of(no_ruled.check_corridor(&self_row, &p)),
            refusal::ROW_UNREADABLE
        );
    }

    #[test]
    fn the_door_admits_a_standing_row_and_refuses_an_active_one_as_not_built() {
        let t = vendored();
        let door = DoorRule::SELF_ROSTER;
        t.admit("community_invite", door)
            .expect("a standing two-path row");
        assert_eq!(
            reason_of(t.admit("default_content", door)),
            refusal::BASE_NOT_BUILT
        );
        assert_eq!(
            reason_of(t.admit("no_such_family", door)),
            refusal::ROW_MISSING
        );
        assert_eq!(
            reason_of(t.admit("community_remove", door)),
            refusal::NOT_TWO_PATH
        );
    }

    #[test]
    fn the_door_refuses_a_row_the_corridor_refuses_by_the_corridors_token() {
        // A one-voter enact on a community row: refused by the corridor.
        let t = edit_row("community_invite", |r| {
            r["enact"] = serde_json::json!({"num": 1, "den": 3});
        });
        assert_eq!(
            reason_of(t.admit("community_invite", DoorRule::SELF_ROSTER)),
            CorridorRefusal::EnactBelowStrictMajority.as_str(),
        );
    }

    #[test]
    fn the_self_rosters_two_rows_are_one_policy_or_they_disagree() {
        let t = self_readable(|_| {});
        let p = t.self_roster().expect("the two rows agree");
        assert!(p.reverse_path);
        let split = self_readable(|v| {
            for r in v["families"].as_array_mut().unwrap() {
                if r["family"] == FAMILY_SELF_ROSTER_EVICT {
                    r["irreversible"] = serde_json::json!(true);
                }
            }
        });
        assert_eq!(reason_of(split.self_roster()), refusal::ROWS_DISAGREE);
        let missing = self_readable(|v| {
            v["families"]
                .as_array_mut()
                .unwrap()
                .retain(|r| r["family"] != FAMILY_SELF_ROSTER_EVICT);
        });
        assert_eq!(reason_of(missing.self_roster()), refusal::ROW_MISSING);
    }

    #[test]
    fn a_threshold_the_reader_does_not_read_is_unreadable() {
        let t = vendored();
        let door = DoorRule::SELF_ROSTER;
        t.policy_of(t.row("community_invite").unwrap(), door)
            .expect("the vendored row reads");
        let read = |f: &dyn Fn(&mut serde_json::Value)| {
            let t = edit_row("community_invite", |r| f(r));
            reason_of(t.policy_of(t.row("community_invite").unwrap(), door))
        };
        assert_eq!(
            read(&|r| r["enact"] = serde_json::json!({"num": 2, "den": 0})),
            refusal::ROW_UNREADABLE,
            "a zero denominator"
        );
        assert_eq!(
            read(&|r| r["cancel"] = serde_json::json!({"num": 1, "den": 0})),
            refusal::ROW_UNREADABLE
        );
        assert_eq!(
            read(&|r| r["cancel"] = serde_json::json!("some other phrase")),
            refusal::ROW_UNREADABLE,
            "a phrase that is not the strict-majority one"
        );
        assert_eq!(
            read(&|r| r["floor"] = serde_json::json!("some other phrase")),
            refusal::ROW_UNREADABLE
        );
        assert_eq!(
            read(&|r| r["enact"] = serde_json::json!("protocol")),
            refusal::ROW_UNREADABLE
        );
        // The two phrases it does read.
        let phrased = edit_row("community_invite", |r| {
            r["cancel"] = serde_json::json!(CANCEL_STRICT_MAJORITY_OF_OTHERS);
            r["cancel_over"] = serde_json::json!("others");
            r["floor"] = serde_json::json!(FLOOR_ONE_VOTER);
        });
        let p = phrased
            .policy_of(phrased.row("community_invite").unwrap(), door)
            .expect("both phrases read");
        assert_eq!(p.cancel, Some(Threshold::StrictMajority));
        assert_eq!(
            p.floor,
            Some(Threshold::Fraction {
                num: 0,
                den: 1,
                cmp: Cmp::AtLeast
            })
        );
    }

    #[test]
    fn a_row_without_a_cancel_names_none_and_a_window_that_stays_open_is_read() {
        use crate::federation::two_path::{AtWindow, CancelOver};
        let door = DoorRule::SELF_ROSTER;
        let t = edit_row("community_invite", |r| {
            r["cancel"] = serde_json::Value::Null;
            r["cancel_over"] = serde_json::json!("\u{2014}");
            r["at_window"] = serde_json::json!("stay_open");
        });
        let p = t
            .policy_of(t.row("community_invite").unwrap(), door)
            .expect("a row with no cancel reads");
        assert_eq!(p.cancel, None);
        assert_eq!(p.cancel_over, CancelOver::Base);
        assert_eq!(p.at_window, AtWindow::StayOpen);
        let cancelled = vendored();
        let p = cancelled
            .policy_of(cancelled.row("community_invite").unwrap(), door)
            .unwrap();
        assert_eq!(p.at_window, AtWindow::Cancel);
        assert_eq!(p.cancel_over, CancelOver::Base);
        // A cancel the row has, over a denominator it does not name.
        let bad = edit_row("community_invite", |r| {
            r["cancel_over"] = serde_json::json!("neither");
        });
        assert_eq!(
            reason_of(bad.policy_of(bad.row("community_invite").unwrap(), door)),
            refusal::ROW_UNREADABLE
        );
        let others = edit_row("community_invite", |r| {
            r["cancel_over"] = serde_json::json!("others");
        });
        assert_eq!(
            others
                .policy_of(others.row("community_invite").unwrap(), door)
                .unwrap()
                .cancel_over,
            CancelOver::Others
        );
        let window = edit_row("community_invite", |r| {
            r["at_window"] = serde_json::json!("lapsed");
        });
        assert_eq!(
            reason_of(window.policy_of(window.row("community_invite").unwrap(), door)),
            refusal::ROW_UNREADABLE
        );
    }
}
