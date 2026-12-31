//! [`PRow`]: one held row, every verified statement over its payload, as the
//! crate's `Row` and `Dated` (`WIRE_MAP.md` sections 1 to 5 and 7.1).

use super::{Id, Key, Ms};
use crate::federation::edition2::door::AdmittedRow;
use crate::federation::edition2::names::{Name, RowId};
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::identity_ref;

/// Why a set of statements cannot be presented as one row.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PresentError {
    /// No statement was given.
    #[error("no statement to present")]
    Empty,
    /// The statements do not all share one row id.
    #[error("statements of different rows")]
    MixedRows,
    /// `first_held_us` is not one entry per statement.
    #[error("first-held list does not match the statements")]
    HeldLength,
    /// An authored row with no held statement whose `iss` is the author.
    #[error("no statement by the author")]
    NoAuthorStatement,
    /// v63.1.0 (CC 3.1.3.2) — a founding `group:roster` with no voice of a
    /// member it lists: it founds no room.
    #[error("no statement by a member the record lists")]
    NoMemberStatement,
    /// `asserted_at` does not fit a signed millisecond count.
    #[error("asserted_at out of range")]
    BadInstant,
    /// An owner binding that is not yet held in both voices (Kernel,
    /// 2026-11-29): not presentable until the bound node and the owner have
    /// each signed.
    #[error("owner binding is not held in both voices")]
    Incomplete,
    /// An owner binding with a statement that is held but not proven (as
    /// [`PresentError::Incomplete`], with the voice held): not presentable
    /// until both statements are proven.
    #[error("a statement of the owner binding is held but not proven")]
    VoiceUnproven,
}

impl PresentError {
    /// Whether nobody who could state the row has stated it here: its author
    /// ([`PresentError::NoAuthorStatement`]), or, for a founding record, a
    /// member it lists ([`PresentError::NoMemberStatement`]). It is no row
    /// yet: a reading that found it by a selector leaves it out, and one that
    /// asked for it by id waits.
    #[must_use]
    pub fn is_no_row_yet(&self) -> bool {
        matches!(
            self,
            PresentError::NoAuthorStatement | PresentError::NoMemberStatement
        )
    }

    /// Whether an owner binding lacks a proven voice of one of its two parties. It is no
    /// binding: anybody can write one about any node, and add a statement in the node's name
    /// that nothing proves.
    #[must_use]
    pub fn is_half_a_binding(&self) -> bool {
        matches!(self, PresentError::Incomplete | PresentError::VoiceUnproven)
    }
}

/// The family id of a group's roster (CC 3.1.3).
const ROSTER_FAMILY: &str = "group:roster";

/// The family id prefix of an owner binding.
const OWNERSHIP_PREFIX: &str = "ownership:";

/// **Whether a row is an owner binding**: a row of the ownership family that
/// is not the withdrawal of one. A `withdraws` or `recants` in that family
/// carries the voice of whoever ends the binding, is never left out as a
/// half-signed binding, and presents like any other row. The one place the
/// question is asked.
#[must_use]
pub fn is_owner_binding(row_type: &str, family: &str) -> bool {
    family.starts_with(OWNERSHIP_PREFIX) && !matches!(row_type, "withdraws" | "recants")
}

/// One verified statement over a row's payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PVoice {
    /// The statement id (one voice).
    pub statement_id: [u8; 32],
    /// The signing key (`kid`), as an identity reference.
    pub key: Key,
    /// The CWT `iss`, as written.
    pub iss: String,
    /// The CWT `iat`, seconds, where the statement carries one.
    pub iat: Option<u64>,
    /// The instant THIS node first held the statement, µs (store-local).
    pub first_held_us: Option<i64>,
}

/// One held row as presented to the crate. Built by [`PRow::from_voices`];
/// the per-view facts are filled by each view's `derive`.
#[derive(Clone, Debug)]
pub struct PRow {
    /// The row id (the object id for a signed object that is not a row).
    pub id: Id,
    /// `Row::signer`: the key of the presenting statement (`WIRE_MAP.md`
    /// section 1: on a counted row, the statement of least statement id).
    pub signer: Key,
    /// Every row id and object id in the row's past that the payload names,
    /// flattened: all it names, less what it does not wait for
    /// (`edition2::index_reads::is_past_name`). [`PRow::refs`] holds every one.
    pub names: Vec<Id>,
    /// The same, with the `refs` member each stands under.
    pub refs: Vec<Name>,
    /// Row type (label -70001).
    pub row_type: String,
    /// Family id (label -70002), as written.
    pub family: String,
    /// The CWT `sub`.
    pub sub: String,
    /// The payload's `author`; `None` on a counted row.
    pub author: Option<String>,
    /// The payload's `asserted_at`, ms.
    pub asserted_at_ms: Ms,
    /// The decoded payload.
    pub payload: Option<Value>,
    /// Every verified statement over the payload, presenting one first.
    pub voices: Vec<PVoice>,
    /// Seat view facts ([`super::seat`]).
    pub seat: super::seat::SeatFacts,
    /// Window view facts ([`super::window`]).
    pub win: super::window::WinFacts,
    /// Key-lane facts ([`super::keys`]).
    pub key: super::keys::KeyFacts,
    /// Content view facts ([`super::content`]).
    pub content: super::content::ContentFacts,
    /// Audience view facts ([`super::audience`]).
    pub aud: super::audience::AudFacts,
    /// Conferral and standing facts ([`super::standing`]).
    pub standing: super::standing::StandingFacts,
    /// MLS facts ([`super::mls`]).
    pub mls: super::mls::MlsFacts,
    /// v63.4.0 — key-grant facts ([`super::key_grant`]), on a row a key-grant
    /// reading presents.
    pub grant: Option<Box<super::key_grant::GrantView>>,
}

impl PRow {
    /// Build ONE row from every held, verified statement of one row id.
    /// `first_held_us[i]` is the instant this node first held `voices[i]`
    /// (store-local, µs), `None` where unknown. The presenting statement is
    /// first in [`PRow::voices`]; the rest follow by statement id.
    ///
    /// The per-view facts are left at their defaults; each view's `derive`
    /// fills them.
    ///
    /// # Errors
    /// [`PresentError`]: no statements, mixed row ids, a held list of the
    /// wrong length, an authored row without its author's statement, an
    /// owner binding held in fewer than both voices, or a founding
    /// `group:roster` with no voice of a member it lists.
    ///
    /// v63.1.0 (CC 3.1.3.2) — the voices of a founding `group:roster` are
    /// those whose key, or issuer, is a member the record lists
    /// ([`is_members_voice`]). The issuer is read as proven, so the caller
    /// passes proven statements only.
    pub fn from_voices(
        voices: &[AdmittedRow],
        first_held_us: &[Option<i64>],
    ) -> Result<PRow, PresentError> {
        Self::build(voices, first_held_us, true)
    }

    /// v63.1.0 — [`PRow::from_voices`] with every statement given kept as a
    /// voice: for CARRYING the statements of a row, whose issuers are not
    /// proven here. Never for a reading.
    ///
    /// # Errors
    /// As [`PRow::from_voices`], the founding `group:roster` case excepted.
    pub(crate) fn from_voices_as_stored(
        voices: &[AdmittedRow],
        first_held_us: &[Option<i64>],
    ) -> Result<PRow, PresentError> {
        Self::build(voices, first_held_us, false)
    }

    fn build(
        voices: &[AdmittedRow],
        first_held_us: &[Option<i64>],
        members_only: bool,
    ) -> Result<PRow, PresentError> {
        let first = voices.first().ok_or(PresentError::Empty)?;
        if first_held_us.len() != voices.len() {
            return Err(PresentError::HeldLength);
        }
        if voices.iter().any(|v| v.row_id != first.row_id) {
            return Err(PresentError::MixedRows);
        }
        // One statement per statement id; the store may offer a voice twice.
        let mut idx: Vec<usize> = (0..voices.len()).collect();
        idx.sort_by_key(|&i| voices[i].statement_id);
        idx.dedup_by_key(|&mut i| voices[i].statement_id);
        // A device-list row (a person's addition or removal of a device): a
        // key on the list speaks only as the person (Kernel 0.7.4,
        // `SeatedKeySignsAsItself`). A statement under the key's own name is
        // no voice of the row, unless it is the statement of the device the
        // row is about (a new device consents to its own addition). Else the
        // least statement id could present it as the row's signer.
        //
        // v63.8.0 (CC 3.3.6) -- the row's author is a voice of it whoever it
        // names: an agent's or a node's owner authors these rows about it. A
        // key that added its own statement to the owner's eviction of it would
        // otherwise leave the row without its author's.
        if first.family == "identity:occurrence" || first.family == "identity:occurrence_revocation"
        {
            let text = |k: &str| {
                first
                    .payload
                    .get_text(k)
                    .and_then(ciris_verify_core::cde::Value::as_text)
                    .map(str::to_owned)
            };
            if let (Some(person), Some(device)) =
                (text("identity_key_id"), text("occurrence_key_id"))
            {
                // Where no statement is the person's or the device's, the row
                // is presented as held and the crate finds no voice in it.
                let kept: Vec<usize> = idx
                    .iter()
                    .copied()
                    .filter(|&i| {
                        let v = &voices[i];
                        v.iss == person
                            || identity_ref(&v.kid) == device
                            || first.author.as_ref() == Some(&v.iss)
                    })
                    .collect();
                if !kept.is_empty() {
                    idx = kept;
                }
            }
        }
        if members_only && is_founding_roster(first) {
            let members = super::seat::roster_keys(&first.payload);
            idx.retain(|&i| is_members_voice(&voices[i], &members));
            if idx.is_empty() {
                return Err(PresentError::NoMemberStatement);
            }
        }

        let owner_binding = is_owner_binding(&first.row_type, &first.family);
        let presenting = if owner_binding {
            // The bound node presents; the owner's statement is the second
            // consent. Both must be held.
            let p = idx.iter().copied().find(|&i| voices[i].iss == first.sub);
            // The owner's own statement is the second consent.
            let owner = first.author.as_deref().is_some_and(|a| {
                idx.iter()
                    .copied()
                    .any(|i| voices[i].iss == a && voices[i].iss != first.sub)
            });
            match p {
                Some(p) if owner => p,
                _ => return Err(PresentError::Incomplete),
            }
        } else if let Some(author) = first.author.as_deref() {
            // Kernel (WIRE_MAP section 1, gap G2): the statement whose `iss`
            // is the author presents; where several are under different
            // kids, the least STATEMENT ID among them (`idx` is in
            // statement-id order). Never arrival order, date or kid order.
            // On a key record the statement must also be signed by the key
            // the record is of (a rotation's old key shares the `iss`).
            idx.iter()
                .copied()
                .find(|&i| {
                    let v = &voices[i];
                    v.iss == author
                        && (first.family != "key:record" || identity_ref(&v.kid) == first.sub)
                })
                .ok_or(PresentError::NoAuthorStatement)?
        } else {
            // With no `author`: on a device-list row (an addition or a
            // removal) the statement of the identity's own key presents where
            // it signed (Kernel: which statement presents changes no answer;
            // our reading after presentation still depends on it, so it is
            // fixed). Else the least statement id.
            let device_list = first.family == "identity:occurrence"
                || first.family == "identity:occurrence_revocation";
            idx.iter()
                .copied()
                .find(|&i| device_list && identity_ref(&voices[i].kid) == voices[i].iss)
                .unwrap_or(idx[0])
        };
        let order: Vec<usize> = std::iter::once(presenting)
            .chain(idx.iter().copied().filter(|&i| i != presenting))
            .collect();
        let lead = &voices[presenting];

        let pvoices: Vec<PVoice> = order
            .iter()
            .map(|&i| PVoice {
                statement_id: voices[i].statement_id,
                key: identity_ref(&voices[i].kid),
                iss: voices[i].iss.clone(),
                iat: voices[i].asserted_at_ms.checked_div(1000),
                first_held_us: first_held_us[i],
            })
            .collect();

        let mut refs: Vec<Name> = Vec::new();
        for &i in &order {
            for n in &voices[i].names {
                if !refs.contains(n) {
                    refs.push(n.clone());
                }
            }
        }
        let mut names: Vec<Id> = Vec::new();
        for n in &refs {
            let past =
                crate::federation::edition2::index_reads::is_past_name(&first.family, &n.role);
            if past && !names.contains(&n.row) {
                names.push(n.row);
            }
        }
        if let Some(d) = lead
            .payload
            .get_text("attached_head_digest")
            .and_then(digest_of)
        {
            let id = RowId(d);
            if !names.contains(&id) {
                names.push(id);
            }
        }

        Ok(PRow {
            id: lead.row_id,
            signer: pvoices[0].key.clone(),
            names,
            refs,
            row_type: lead.row_type.clone(),
            family: lead.family.clone(),
            sub: lead.sub.clone(),
            author: lead.author.clone(),
            asserted_at_ms: i64::try_from(lead.asserted_at_ms)
                .map_err(|_| PresentError::BadInstant)?,
            payload: Some(lead.payload.clone()),
            voices: pvoices,
            seat: Default::default(),
            win: Default::default(),
            key: Default::default(),
            content: Default::default(),
            aud: Default::default(),
            standing: Default::default(),
            mls: Default::default(),
            grant: None,
        })
    }
}

/// Whether the row is the first record of a group: a `group:roster` that
/// names no `refs.head`. A composer (`withdraws`, `recants`) carries its
/// target's family and is no record of its own.
fn is_founding_roster(v: &AdmittedRow) -> bool {
    v.family == ROSTER_FAMILY
        && !ciris_verify_core::edition2::is_composer(&v.row_type)
        && v.names.iter().all(|n| n.role != "head")
}

/// Whether the voice is a listed member's: signed by the member's key, or by
/// a further key of theirs (`iss` is the member). The one rule of who speaks
/// on a founding record. The answer is as good as `iss`: a caller that has not
/// proven the statement asks only what it claims.
pub(crate) fn is_members_voice(v: &AdmittedRow, members: &std::collections::BTreeSet<Key>) -> bool {
    members.contains(&v.iss) || members.contains(&identity_ref(&v.kid))
}

/// A `hash-digest` (`[-16, bytes32]`, or the bare 32 bytes).
fn digest_of(v: &Value) -> Option<[u8; 32]> {
    match v {
        Value::Bytes(b) => <[u8; 32]>::try_from(b.as_slice()).ok(),
        Value::Array(a) => match a.as_slice() {
            [alg, d] if alg.as_i64() == Some(-16) => <[u8; 32]>::try_from(d.as_bytes()?).ok(),
            _ => None,
        },
        _ => None,
    }
}

impl super::k5::Row for PRow {
    type Id = Id;
    type Key = Key;
    fn id(&self) -> &Id {
        &self.id
    }
    fn names(&self) -> &[Id] {
        &self.names
    }
    fn signer(&self) -> &Key {
        &self.signer
    }
    fn is_parent(&self, id: &Id) -> bool {
        super::k5::window::is_parent_of(self, id)
    }
}

impl super::k5::Dated for PRow {
    type Instant = Ms;
    fn asserted_at(&self) -> Option<Ms> {
        Some(self.asserted_at_ms)
    }
}

#[cfg(test)]
mod owner_binding_tests {
    use super::is_owner_binding;
    use crate::federation::types::attestation_type as t;

    const OWNERSHIP: &str = "ownership:{relation}:{target_kind}:{version}";

    /// Every row type the registry knows, in the ownership family: a withdrawal
    /// or a recant is no binding; the rest are read as bindings (a binding is a
    /// `delegates_to`; `scores` and `supersedes` in that family count as
    /// bindings today).
    #[test]
    fn every_row_type_is_decided() {
        // A new row type must be decided here.
        assert_eq!(t::ALL.len(), 5, "{:?}", t::ALL);
        for ty in t::ALL {
            let want = !matches!(*ty, t::WITHDRAWS | t::RECANTS);
            assert_eq!(is_owner_binding(ty, OWNERSHIP), want, "{ty}");
        }
        for ty in [t::DELEGATES_TO, t::SCORES, t::SUPERSEDES] {
            assert!(is_owner_binding(ty, OWNERSHIP), "{ty}");
        }
    }

    /// No row of another family is a binding, whatever its type.
    #[test]
    fn no_other_family_is_a_binding() {
        for ty in t::ALL {
            for fam in [
                "self:delegates_to",
                "identity:occurrence",
                "config:x:v1",
                "",
            ] {
                assert!(!is_owner_binding(ty, fam), "{ty} in {fam:?}");
            }
        }
    }
}
