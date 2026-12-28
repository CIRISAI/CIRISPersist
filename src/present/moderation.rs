//! `moderation::ModerationRow` for [`PRow`] (Kernel 0.6.11; CC 4.5.13, the
//! viewer's consent behind the interstitial). Lane MODERATION.
//!
//! Maps wire members to accessors and decides nothing: a `view_consent:{class}`
//! row (author, `sub` and signer the viewer), its `{class}` the flag it
//! answers, the item under `refs.also.cites`, and a `withdraws` naming a row.
//! Whether the row is placed where the item is placed is a fact of TWO rows;
//! the ask layer sets [`super::seat::SeatFacts::view_placed`].

use super::k5::moderation::ModerationRow;
use super::{Id, Key, PRow};
use ciris_verify_core::namespace_match::family_id;

/// The family pattern of a viewer's consent.
pub const P_VIEW_CONSENT: &str = "view_consent:{class}";

impl ModerationRow for PRow {
    fn is_view_consent(&self) -> bool {
        self.family == family_id(P_VIEW_CONSENT)
    }

    fn view_class(&self) -> Option<&str> {
        if !self.is_view_consent() {
            return None;
        }
        let d = self.payload.as_ref()?.get_text("dimension")?.as_text()?;
        d.split(':').nth(1)
    }

    fn view_sub(&self) -> Option<&Key> {
        self.is_view_consent().then_some(&self.sub)
    }

    fn view_cites(&self) -> &[Id] {
        if self.is_view_consent() {
            &self.seat.cites
        } else {
            &[]
        }
    }

    fn view_placed(&self) -> bool {
        self.is_view_consent() && self.seat.view_placed
    }

    fn view_withdraws(&self) -> Option<&Id> {
        if self.row_type == "withdraws" {
            self.seat.target.as_ref()
        } else {
            None
        }
    }

    // v63.4.0 (Kernel 0.9.0; CC 4.5.13, a moderator's withhold).
    fn flag_class(&self) -> Option<&str> {
        if !self.is_content_flag() {
            return None;
        }
        let d = self.payload.as_ref()?.get_text("dimension")?.as_text()?;
        d.split(':').nth(1)
    }

    fn flag_item(&self) -> Option<&Id> {
        self.flagged_item()
    }

    fn flag_withdraws(&self) -> Option<&Id> {
        self.view_withdraws()
    }
}

impl PRow {
    /// Whether the row is a `content_class:{class}` flag.
    pub(crate) fn is_content_flag(&self) -> bool {
        self.row_type != "withdraws" && self.family == family_id("content_class:{class}")
    }

    /// The item a content flag is about: the one row it cites, or, where it
    /// cites several, the one the ask layer found to be the item.
    pub(crate) fn flagged_item(&self) -> Option<&Id> {
        self.is_content_flag().then_some(())?;
        if self.seat.flag_item.is_some() {
            return self.seat.flag_item.as_ref();
        }
        let mut cited = self.refs.iter().filter(|n| n.role == "also:cites");
        match (cited.next(), cited.next()) {
            (Some(one), None) => Some(&one.row),
            _ => None,
        }
    }
}
