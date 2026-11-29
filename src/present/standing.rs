//! `conferral::ConferralRow`, `standing::StandingRow` and
//! `trust_rows::TrustRow` for [`PRow`] (`WIRE_MAP.md` sections 6.2, 7.4,
//! 7.8, 7.9). Lane ROOT.

/// What the conferral and standing views read off a row, derived once.
#[derive(Clone, Debug, Default)]
pub struct StandingFacts {}

impl super::k5::trust_rows::TrustRow for super::PRow {}
