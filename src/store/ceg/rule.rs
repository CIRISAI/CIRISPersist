//! What a statement is found by, read from its bytes.
//!
//! The keys are those of `design/ceg-store/step2/ROWS.md`, section 3. One place makes them ([`Keys`]), for the rule
//! that puts a statement under a key and for the read that asks for it.
//!
//! **To find a statement by one thing more:** a kind in [`Keys`], a line in [`read_row`], and the new hash in `rule/readings.txt`: its test says how.
//! Each key is an entry in the index for every statement that has it.
use ceg_store::types::{Id, Key, Reading, Rule};
use ciris_verify_core::namespace_match::family_id;
use sha2::{Digest, Sha256};

use crate::ask::rows::{attached_digest, decode_statement};
use crate::federation::edition2::door::AdmittedRow;
use crate::federation::edition2::index_reads::{is_past_name, room_of, scan_columns_of};
use crate::federation::edition2::liveness::statement_parts;
use crate::federation::edition2::names::{names_of, RowId};
use crate::federation::edition2::store::{address_of, placement_of, ROW_TYP};

/// Raise it to have the index of every store made again from the log. A change of what [`CegRule::read`] gives needs no other number here,
/// for the hash in [`READINGS`] is then another one.
const REVISION: &str = "rows/3";

/// One hash of what the rule reads from many statements (`rule/tests.rs`, which fails when it is not true any more).
const READINGS: &str = include_str!("rule/readings.txt");

/// **Which program this is**, for whoever asks whether another one has read the statements ([`super::look`]). Two builds of one version with the
/// same readings are one: what is between them the tests of the rule have to see.
pub(super) fn build() -> u64 {
    number_of(&[
        env!("CARGO_PKG_VERSION"),
        crate::ask::voice_gate::PROOF_RULES,
        REVISION,
        READINGS,
        include_str!("rule/verify_source.txt"),
    ])
}

#[cfg(test)]
pub(super) mod tests;

/// Persist's rule for the store's index.
#[derive(Default)]
pub(crate) struct CegRule {
    /// The index that is there lacks something, so the next question for the version gets another number.
    doubted: std::sync::atomic::AtomicBool,
}

impl CegRule {
    /// For an open that is to make the index again, though it is of this version. The store asks for the version to see whether the
    /// index fits, and again for the number that it writes into the new one: the first is a wrong one and the rest are right. So the
    /// index is made once, the names of lost facts are taken over from the old one, and the open after this one leaves it alone.
    pub(super) fn that_makes_the_index_again() -> Self {
        Self {
            doubted: true.into(),
        }
    }
}

impl Rule for CegRule {
    /// Our own revision and what the rule reads. **Not the release of CIRISVerify**: one that reads nothing otherwise leaves the index as it is,
    /// and with 1,000,000 statements it takes 90 s to make it again. The proofs of statements have the rules they were made under in their
    /// own keys ([`super::spaces::VOICE_PROOF`]).
    fn version(&self) -> u64 {
        let version = number_of(&[REVISION, READINGS]);
        match self
            .doubted
            .swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            true => !version,
            false => version,
        }
    }

    fn read(&self, statement: &[u8]) -> Reading {
        match typ_of(statement) {
            Some(typ) if typ != ROW_TYP => Reading {
                keys: vec![Keys::typ(&typ)],
                ..Reading::default()
            },
            // what does not decode is found by its ids and in the feed
            _ => {
                let reading = decode_statement(statement).map(|row| read_row(&row));
                #[cfg(test)]
                let reading = reading.map(|r| tests::blind(statement, r));
                reading.unwrap_or_default()
            }
        }
    }
}

/// The `typ` a statement states (COSE label 16). A row may state none.
pub(super) fn typ_of(statement: &[u8]) -> Option<String> {
    let (protected, _) = statement_parts(statement)?;
    Some(protected.get_int(16)?.as_text()?.to_owned())
}

/// Which names of a row are followed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Names {
    /// In any role, and by its `attached_head_digest`: what is "over" a row.
    All,
    /// Those that are part of its past ([`is_past_name`], v63.7.0).
    Past,
}

/// The rows a row names. Reads the header and the payload only.
pub(super) fn names_in(statement: &[u8], which: Names) -> Vec<RowId> {
    let Some((protected, payload)) = statement_parts(statement) else {
        return vec![];
    };
    let header = |label| protected.get_int(label).and_then(|t| t.as_text());
    // a signed object names nothing
    if header(16).is_some_and(|t| t != ROW_TYP) {
        return vec![];
    }
    let family = header(-70002).unwrap_or_default();
    let names = names_of(&payload).unwrap_or_default().into_iter();
    let followed = names.filter(|n| which == Names::All || is_past_name(family, &n.role));
    let mut names: Vec<RowId> = followed.map(|n| n.row).collect();
    names.extend(attached_digest(&payload));
    names
}

/// The two families an occurrence key is read of.
pub(super) fn occurrence_families() -> [String; 2] {
    [
        family_id("identity:occurrence"),
        family_id("identity:occurrence_revocation"),
    ]
}

fn read_row(row: &AdmittedRow) -> Reading {
    let columns = scan_columns_of(row);
    let (placement, recipient) = placement_of(row);
    let own = placement.as_deref() == Some("self");
    let targets: Vec<&Id> = row
        .names
        .iter()
        .filter(|n| n.role == "target")
        .map(|n| &n.row.0)
        .collect();

    let mut keys = vec![Keys::family(&row.family), Keys::signer(&row.kid)];
    let mut by_row = vec![];
    let mut is = |side: Side, who: &str| {
        keys.push(Keys::in_family(side, &row.family, who));
        by_row.push(Keys::person(side, own, who));
    };
    match row.author.as_deref() {
        Some(author) if author == row.sub => is(Side::Both, author),
        author => {
            is(Side::Sub, &row.sub);
            if let Some(author) = author {
                is(Side::Author, author);
            }
        }
    }
    by_row.extend(recipient.map(|r| Keys::recipient(&r)));
    keys.extend(address_of(row).map(|a| Keys::address(&row.family, &a)));
    if occurrence_families().contains(&row.family) {
        let named = [&columns.identity_key_id, &columns.occurrence_key_id];
        keys.extend(named.into_iter().flatten().map(|k| Keys::occurrence(k)));
    }
    keys.extend(room_of(&row.family, &row.payload).map(|group| Keys::roster(&group)));
    if !targets.is_empty() {
        keys.push(Keys::targets());
        keys.extend(targets.into_iter().map(Keys::target));
    }
    let mut names: Vec<Id> = row.names.iter().map(|n| n.row.0).collect();
    names.extend(columns.attached.map(|a| a.0));
    Reading {
        names,
        keys,
        by_row,
        room: None,
    }
}

/// How a row has somebody: as its `sub`, as its author, or as both. A usual message has one key as both and would
/// else be under two.
#[derive(Clone, Copy)]
pub(super) enum Side {
    Sub = 0,
    Author = 1,
    Both = 2,
}

/// The keys. The first byte is the kind and the rest the first 15 bytes of a hash, so two kinds never meet.
pub(super) struct Keys;

impl Keys {
    /// The signed objects of a type. Rows are not under it.
    pub(super) fn typ(typ: &str) -> Key {
        key(1, &[typ.as_bytes()])
    }
    /// The rows of a family.
    pub(super) fn family(family: &str) -> Key {
        key(2, &[family.as_bytes()])
    }
    /// The rows a key signed a statement of.
    pub(super) fn signer(kid: &[u8; 32]) -> Key {
        key(3, &[kid])
    }
    /// The rows of an occurrence family that have this as `identity_key_id` or `occurrence_key_id`.
    pub(super) fn occurrence(who: &str) -> Key {
        key(4, &[who.as_bytes()])
    }
    /// The rows of a family at an address.
    pub(super) fn address(family: &str, address: &str) -> Key {
        key(5, &[family.as_bytes(), address.as_bytes()])
    }
    /// The rows that name this one as `target`.
    pub(super) fn target(row: &Id) -> Key {
        key(6, &[row])
    }
    /// The rows that name any row as `target`.
    pub(super) fn targets() -> Key {
        key(7, &[])
    }
    /// In order of row id: the rows addressed to somebody.
    pub(super) fn recipient(who: &str) -> Key {
        key(8, &[who.as_bytes()])
    }
    /// The membership records of a room, by the 32 bytes of its group id.
    pub(super) fn roster(group: &[u8; 32]) -> Key {
        key(9, &[group])
    }
    /// The rows of a family that have somebody on this side.
    pub(super) fn in_family(side: Side, family: &str, who: &str) -> Key {
        key(16 + side as u8, &[family.as_bytes(), who.as_bytes()])
    }
    /// In order of row id: the rows that have somebody on this side, those that state `self` apart (`own`).
    pub(super) fn person(side: Side, own: bool, who: &str) -> Key {
        key(24 + 4 * u8::from(own) + side as u8, &[who.as_bytes()])
    }
    /// In order of row id: the rows by or about somebody. Without `own`, those that state `self` are left out.
    pub(super) fn of_person(who: &str, own: bool) -> Vec<Key> {
        let open = [Side::Sub, Side::Author, Side::Both].map(|side| Self::person(side, false, who));
        let own = [Side::Sub, Side::Author, Side::Both]
            .map(|side| Self::person(side, true, who))
            .into_iter()
            .filter(|_| own);
        open.into_iter().chain(own).collect()
    }
    /// In order of row id: the rows about somebody.
    pub(super) fn of_subject(who: &str) -> [Key; 4] {
        [
            Self::person(Side::Sub, false, who),
            Self::person(Side::Both, false, who),
            Self::person(Side::Sub, true, who),
            Self::person(Side::Both, true, who),
        ]
    }
    /// The rows of a family about somebody.
    pub(super) fn about(family: &str, sub: &str) -> [Key; 2] {
        [Side::Sub, Side::Both].map(|side| Self::in_family(side, family, sub))
    }
    /// The rows of a family by somebody.
    pub(super) fn by(family: &str, author: &str) -> [Key; 2] {
        [Side::Author, Side::Both].map(|side| Self::in_family(side, family, author))
    }
}

fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p);
    }
    h.finalize().into()
}

fn key(kind: u8, parts: &[&[u8]]) -> Key {
    let mut key = [kind; 16];
    key[1..].copy_from_slice(&hash(parts)[..15]);
    key
}

/// A number for some texts.
pub(super) fn number_of(texts: &[&str]) -> u64 {
    let texts: Vec<&[u8]> = texts.iter().map(|t| t.as_bytes()).collect();
    hash(&texts)[..8]
        .iter()
        .fold(0, |n, b| n << 8 | u64::from(*b))
}
