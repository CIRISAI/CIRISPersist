//! v63.7.0 (CC 3.4 "A node's refusal of a peer"; Kernel 0.12) -- what a row
//! says to the Kernel's refusal reading (`refused_peer`,
//! `refused_peer_gather`), read off its own payload. Nothing is decided here.

use super::kind::{dimension, registry_pattern};
use super::seat::{group_id_bytes, SeatFacts};
use super::{k5, Id, Key, PRow};
use crate::federation::edition2::names::Name;
use crate::federation::edition2::room_content::is_content_family;
use ciris_verify_core::cde::Value;
use k5::contact_end::ContactRow;
use k5::refused_peer::{RefusedPeerRow, RowKinds, ADMISSION, REFUSED_PEER};
use k5::seat::{Obj, SeatKind};

/// The words of a row the refusal reading asks for beside the seat's and the
/// key lane's.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RefusedFacts {
    /// The payload's `for_key_id`.
    for_key: Option<Key>,
    /// The family name the crate compares: a configuration's dimension without
    /// its version, a takedown's stem, else the registry's pattern.
    family: Option<String>,
    /// The peers a refusal, or an admission configuration, names.
    peers: Vec<Key>,
    /// The digests of the bytes the row commits to.
    commits: Vec<[u8; 32]>,
    /// The name of the roster the row is on.
    roster: Option<Obj<Id, Key>>,
    /// The room the row is in, as its founding row; where that is not held,
    /// the bytes of the group id, a row nobody holds: the reading waits on it.
    room: Option<Obj<Id, Key>>,
    /// Whether the row is a room's content: a message, a post, a file.
    content: bool,
    /// What the row names as its series alone (`refs.prev`, `refs.further_prev`;
    /// CC 3.1.3.2): its author's rows before it, which content does not wait for.
    series: Vec<Id>,
}

/// [`RefusedFacts`] of `row`, whose seat facts are `seat`. `founding` gives a
/// group id's founding row, where it is held.
#[must_use]
pub(super) fn facts(
    row: &PRow,
    seat: &SeatFacts,
    founding: &dyn Fn(&Id) -> Option<Id>,
) -> RefusedFacts {
    let Some(p) = row.payload.as_ref() else {
        return RefusedFacts::default();
    };
    let text = |k: &str| p.get_text(k).and_then(Value::as_text).map(str::to_owned);
    let pattern = registry_pattern(&row.family);
    // A withdrawal of a refusal is no refusal: it states no dimension.
    let family = match pattern.as_str() {
        "config:{scope}" => dimension(p).map(|d| without_version(d).to_owned()),
        "takedown_notice:{basis}" => Some("takedown_notice".to_owned()),
        _ => Some(pattern.clone()),
    };
    let body = |k: &str| p.get_text("body").and_then(|b| b.get_text(k));
    let peers = match family.as_deref() {
        Some(REFUSED_PEER) => body("refused_peer").map(keys).unwrap_or_default(),
        Some(ADMISSION) => body("refused_peers").map(keys).unwrap_or_default(),
        _ => Vec::new(),
    };
    let mut commits: Vec<[u8; 32]> = crate::ask::seats::file_digest_of(row)
        .into_iter()
        .chain(super::audience::blind_digests(row))
        .collect();
    commits.sort_unstable();
    commits.dedup();
    let roster = match pattern.as_str() {
        // A device list, a person's or a voice's, is named by the key that
        // began it.
        "identity:occurrence" | "identity:occurrence_revocation" => {
            text("identity_key_id").map(Obj::Key)
        }
        // The record that begins such a list is on it; any other is on none.
        "key:record" => (seat.obj == Some(Obj::Row(row.id))).then(|| Obj::Key(row.signer.clone())),
        // A vote in a person's own list names the person.
        "objection:{state}" if text("cohort").as_deref() == Some("self") => {
            text("cohort_key_id").map(Obj::Key)
        }
        _ => ["group", "community_id", "family_id"]
            .iter()
            .find_map(|m| text(m))
            .and_then(|g| group_id_bytes(&g))
            .map(Obj::Row),
    };
    let room = match &roster {
        Some(Obj::Row(g)) => Some(Obj::Row(founding(g).unwrap_or(*g))),
        _ => None,
    };
    let is_series = |n: &Name| matches!(n.role.as_str(), "prev" | "further_prev");
    let (series, others): (Vec<&Name>, Vec<&Name>) = row.refs.iter().partition(|n| is_series(n));
    let mut series: Vec<Id> = series.iter().map(|n| n.row).collect();
    series.retain(|id| others.iter().all(|n| n.row != *id));
    RefusedFacts {
        room,
        for_key: text("for_key_id"),
        family,
        peers,
        commits,
        roster,
        content: is_content_family(&row.family, dimension(p)),
        series,
    }
}

/// `dimension` without its last segment, where that is a version (`v1`).
fn without_version(dimension: &str) -> &str {
    dimension
        .rsplit_once(":v")
        .filter(|(_, v)| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        .map_or(dimension, |(stem, _)| stem)
}

/// The keys a member states: one text, or a list of texts.
fn keys(v: &Value) -> Vec<Key> {
    let one = |v: &Value| v.as_text().filter(|t| !t.is_empty()).map(str::to_owned);
    match v.as_array() {
        Some(a) => a.iter().filter_map(one).collect(),
        None => one(v).into_iter().collect(),
    }
}

impl ContactRow for PRow {
    fn for_key(&self) -> Option<&Key> {
        self.seat.refused.for_key.as_ref()
    }
}

impl RefusedPeerRow for PRow {
    type Digest = [u8; 32];
    fn family(&self) -> Option<&str> {
        self.seat.refused.family.as_deref()
    }
    fn peers(&self) -> &[Key] {
        &self.seat.refused.peers
    }
    fn commits(&self) -> &[[u8; 32]] {
        &self.seat.refused.commits
    }
    fn row_room(&self) -> Option<Obj<Id, Key>> {
        self.seat.refused.room.clone()
    }
    fn is_content(&self) -> bool {
        self.seat.refused.content
    }
    fn prev_names(&self) -> &[Id] {
        &self.seat.refused.series
    }
    fn roster_name(&self) -> Option<Obj<Id, Key>> {
        self.seat.refused.roster.clone()
    }
    fn row_kinds(&self) -> RowKinds {
        let kind = self.seat.kind;
        // A window's rows open or answer a change; a resignation is a
        // withdrawal that names its room.
        let window = registry_pattern(&self.family) == "window:{state}";
        RowKinds {
            roster_change: self.seat.resigns
                || window
                || matches!(
                    kind,
                    SeatKind::Offer
                        | SeatKind::Unseat
                        | SeatKind::Proposal
                        | SeatKind::Accept
                        | SeatKind::Decline
                ),
            vote: window
                || matches!(
                    kind,
                    SeatKind::Answer
                        | SeatKind::Cosign
                        | SeatKind::Accept
                        | SeatKind::Decline
                        | SeatKind::Ack
                        | SeatKind::Ballot
                )
                || matches!(
                    registry_pattern(&self.family).as_str(),
                    "objection:{state}" | "act:ack"
                ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dimension_loses_its_version_alone() {
        assert_eq!(without_version("config:refused_peer:v1"), REFUSED_PEER);
        assert_eq!(without_version("config:admission:v12"), ADMISSION);
        for d in ["config:refused_peer", "config:v", "config:vx1", "a:v1:b"] {
            assert_eq!(without_version(d), d);
        }
    }

    #[test]
    fn a_member_states_one_key_or_a_list() {
        let t = |s: &str| Value::Text(s.to_owned());
        assert_eq!(keys(&t("P")), ["P"]);
        assert_eq!(keys(&Value::Array(vec![t("P"), t(""), t("Q")])), ["P", "Q"]);
        assert!(keys(&t("")).is_empty());
        assert!(keys(&Value::Uint(1)).is_empty());
    }
}
