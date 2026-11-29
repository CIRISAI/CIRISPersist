//! `seat::SeatRow` for [`PRow`] (`WIRE_MAP.md` section 7.2). Lane SEAT.

use super::{PRow, Word};

/// What the seat view reads off a row, derived once.
#[derive(Clone, Debug, Default)]
pub struct SeatFacts {}

impl super::k5::seat::SeatRow for PRow {
    type Word = Word;
    fn seat_kind(&self) -> super::k5::seat::SeatKind {
        super::k5::seat::SeatKind::Other
    }
    fn word(s: &'static str) -> Word {
        s.into()
    }
}
