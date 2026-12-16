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
    /// `WindowRow::at`: a receipt's or landing's `asserted_at`.
    pub at: Option<Ms>,
    /// `WindowRow::proposes`: an opener's act and its scope class, as the
    /// kernel's `seat::act_of` reads them over the held rows (the caller
    /// states it; the row alone does not carry it).
    pub proposes: Option<(Act, ScopeClass)>,
}

/// The identity-reference prefix a key `sub` carries.
const KEY_PREFIX: &str = ciris_verify_core::edition2::IDENTITY_REF_PREFIX;

/// The row's dimension leaf (`membership:widening:v1`), as written.
fn leaf(row: &PRow) -> Option<&str> {
    row.payload.as_ref()?.get_text("dimension")?.as_text()
}

/// Fill [`PRow::win`] from the row and the caller's table facts.
pub fn derive(row: &mut PRow, ctx: &WinCtx) {
    let mut f = WinFacts::default();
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
        // CC 3.1.4: the payload member `choice` is `for` or `against`.
        ["ballot", "moderation_action", ..] => {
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
    fn proposes(&self) -> Option<(Act, ScopeClass)> {
        self.win.proposes
    }
}
