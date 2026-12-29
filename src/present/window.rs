//! `window::WindowRow` for [`PRow`] (`WIRE_MAP.md` sections 6.1 and 7.3). Lane WINDOW.
//!
//! Maps wire members to accessors and decides nothing. What the row alone
//! gives is read here: the dimension leaf (a window family's kind, an
//! answer's word), `refs.prev` (a landing's receipt), `asserted_at`, and the
//! CWT `sub`. What a window's opener is comes from the acts table (**T**), so
//! the caller supplies it in [`WinCtx`].

use super::k5::seat::{Act, ScopeClass};
use super::k5::window::WinKind;
use super::{Id, Key, Ms, PRow, Word};

/// What the caller supplies per row: the table facts no single row carries
/// (`WIRE_MAP.md` section 7.3, **T**).
#[derive(Clone, Debug, Default)]
pub struct WinCtx {
    /// The window name of this row's act in the acts table, where the act's
    /// table row has a window: the row then opens that window.
    pub window: Option<Word>,
}

/// What the window view reads off a row, derived once.
#[derive(Clone, Debug, Default)]
pub struct WinFacts {
    /// `WindowRow::win_kind`.
    pub kind: Option<WinKind>,
    /// `WindowRow::window`: an opener's window name (from [`WinCtx`]).
    pub window: Option<Word>,
    /// `WindowRow::target_key`: an opener's `sub`, where it is a key.
    pub target_key: Option<Key>,
    /// `WindowRow::says`.
    pub says: Option<Word>,
    /// `WindowRow::receipt`: a landing's `refs.prev`.
    pub receipt: Option<Id>,
    /// `WindowRow::at`: the row's own `asserted_at`, on every row.
    pub at: Option<Ms>,
    /// `WindowRow::proposes`: an opener's act and its scope class, as the
    /// kernel's `seat::act_of` reads them over the held rows (the caller
    /// states it; the row alone does not carry it).
    pub proposes: Option<(Act, ScopeClass)>,
    /// `WindowRow::cited`: on a receipt (`window:held`), the rows it cites under
    /// `refs.also.cites`; `None` on every other row.
    pub cited: Option<Vec<Id>>,
    /// `WindowRow::named_as_parent`: the ids the row names under an ordinary
    /// parent role, beside any it also cites or trusts.
    pub as_parent: Vec<Id>,
}

/// The identity-reference prefix a key `sub` carries.
const KEY_PREFIX: &str = ciris_verify_core::edition2::IDENTITY_REF_PREFIX;

/// The row's dimension leaf (`membership:widening:v1`), as written.
fn leaf(row: &PRow) -> Option<&str> {
    row.payload.as_ref()?.get_text("dimension")?.as_text()
}

/// Fill [`PRow::win`] from the row and the caller's table facts.
pub fn derive(row: &mut PRow, ctx: &WinCtx) {
    // The signer's own instant is stated on EVERY row, whatever its kind: a row
    // presented without one reads as a sign of life and stops a one-day removal.
    let mut f = WinFacts {
        at: Some(row.asserted_at_ms),
        ..WinFacts::default()
    };
    let segs: Vec<&str> = leaf(row)
        .map(|l| l.split(':').collect())
        .unwrap_or_default();
    match segs.as_slice() {
        // `objection:{state}:vN`: an answer; the states the table reads.
        ["objection", state @ ("assent" | "raised"), _] => {
            f.kind = Some(WinKind::Answer);
            f.says = Some((*state).into());
        }
        // A ranked window reads the moderator ballot as an answer; it says
        // no word (its `ranks` are read by the seat view).
        ["ballot", "moderator", _] => f.kind = Some(WinKind::Answer),
        // CC 3.1.4: the payload member `choice` is `for` or `against`. A `for` that names
        // a head is a moderator's keep and no answer.
        ["ballot", "moderation_action", ..] if !row.is_moderators_keep() => {
            f.kind = Some(WinKind::Answer);
            f.says = row
                .payload
                .as_ref()
                .and_then(|p| p.get_text("choice"))
                .and_then(|v| v.as_text())
                .filter(|w| matches!(*w, "for" | "against"))
                .map(Into::into);
        }
        ["window", "held", _] => {
            f.kind = Some(WinKind::Receipt);
            f.at = Some(row.asserted_at_ms);
            let cited: Vec<Id> = row
                .refs
                .iter()
                .filter(|n| n.role == "also:cites")
                .map(|n| n.row)
                .collect();
            f.cited = (!cited.is_empty()).then_some(cited);
        }
        ["window", "landed", _] => {
            f.kind = Some(WinKind::Landing);
            f.says = Some("landed".into());
            f.receipt = refs_prev(row);
            f.at = Some(row.asserted_at_ms);
        }
        ["window", "refused", _] => {
            f.kind = Some(WinKind::Landing);
            f.says = Some("refused".into());
            f.receipt = refs_prev(row);
            f.at = Some(row.asserted_at_ms);
        }
        _ => {}
    }
    // A row a waiting row cites is only a reference. On any other row the cites
    // are parents, a row that is cited and trusted included: a removal cites
    // the yes an earlier add landed by, and may trust the same row.
    let waiting = f.kind == Some(WinKind::Receipt);
    f.as_parent = row
        .refs
        .iter()
        .filter(|n| n.role != "trusted_through" && !(waiting && n.role == "also:cites"))
        .map(|n| n.row)
        .collect();
    if f.kind.is_none() {
        if let Some(w) = &ctx.window {
            f.kind = Some(WinKind::Open);
            f.window = Some(w.clone());
            if row.sub.starts_with(KEY_PREFIX) {
                f.target_key = Some(row.sub.clone());
            }
        }
    }
    row.win = f;
}

/// The row a landing's `refs.prev` names, where it names exactly one.
fn refs_prev(row: &PRow) -> Option<Id> {
    crate::federation::edition2::names::single(&row.refs, "prev")
}

impl super::k5::window::WindowRow for PRow {
    type T = Ms;
    fn win_kind(&self) -> Option<WinKind> {
        self.win.kind
    }
    fn window(&self) -> Option<&Word> {
        self.win.window.as_ref()
    }
    fn target_key(&self) -> Option<&Key> {
        self.win.target_key.as_ref()
    }
    fn receipt(&self) -> Option<&Id> {
        self.win.receipt.as_ref()
    }
    fn at(&self) -> Option<Ms> {
        self.win.at
    }
    /// A landing comes at least the window's length after its receipt. The
    /// length is the policy table's `window_secs` for the self roster's
    /// windows, in persist's ticks (milliseconds), as `WindowSpec::secs` is;
    /// it is never a literal and never read from a row. A landing dated before
    /// its receipt, or a row that states no instant, did not span it.
    fn spans_window(&self, receipt: &Self) -> Option<bool> {
        let len = (*SELF_ROSTER_WINDOW_MS)?;
        match (self.win.at, receipt.win.at) {
            (Some(landed), Some(held)) => Some(landed >= held && landed - held >= len),
            _ => Some(false),
        }
    }
    fn proposes(&self) -> Option<(Act, ScopeClass)> {
        self.win.proposes
    }
    fn cited(&self) -> Option<&[Id]> {
        self.win.cited.as_deref()
    }
    fn named_as_parent(&self) -> &[Id] {
        &self.win.as_parent
    }
    fn self_revocation(&self) -> Option<(&Key, Option<Ms>)> {
        self.key.revocation.as_ref().map(|(k, t)| (k, *t))
    }
}

/// The length of the self roster's windows in milliseconds: the policy table's
/// `window_secs` of the rows `self_roster_add` and `self_roster_evict` (the
/// table gives both the same length; where it gave two, none is read). The
/// rows count two kinds of list (`self+key`), so the crate gives a table only
/// for a named one; the length is the row's and the same for both.
static SELF_ROSTER_WINDOW_MS: std::sync::LazyLock<Option<Ms>> = std::sync::LazyLock::new(|| {
    use super::tables::{policy_rows, policy_table, window_spec};
    const POLICY_JSON: &str = include_str!("../federation/namespace/governance_policy.json");
    let rows = policy_rows(POLICY_JSON).ok()?;
    let table = policy_table(POLICY_JSON).ok()?;
    let mut lens = ["self_roster_add", "self_roster_evict"].map(|f| {
        let row = rows.iter().find(|r| r.family == f)?;
        let active = (row.base == "active" && row.stated_census.is_none())
            .then_some(super::k5::window::Active::WithinK);
        window_spec(row, &table, active, Some("self"))
            .ok()
            .map(|s| s.secs)
    });
    let [a, b] = &mut lens;
    (a.is_some() && *a == *b).then(|| a.take()).flatten()
});
