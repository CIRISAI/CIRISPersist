//! `window::WindowRow` for [`PRow`] (`WIRE_MAP.md` section 7.3). Lane WINDOW.

use super::{Ms, PRow};

/// What the window view reads off a row, derived once.
#[derive(Clone, Debug, Default)]
pub struct WinFacts {}

impl super::k5::window::WindowRow for PRow {
    type T = Ms;
    fn win_kind(&self) -> Option<super::k5::window::WinKind> {
        None
    }
}
