//! v62.0.3 (pre12) — `mls::LeafVouchRow` and `mls::CommitRow` for [`PRow`]
//! (Kernel 0.6.11, `mls.rs`; CC 5.1). Maps wire members to accessors and
//! decides nothing.
//!
//! What the row alone gives is read here ([`derive`]): the member (`author`),
//! the term (`valid_from`, `valid_until`), the vouch a `withdraws` names, a
//! Commit's `prev`, `further_prev` and the KeyPackages it spends
//! (`also.cites`); the roster head is the seat view's `head`. Two inputs no
//! single row carries are the READER's, set by [`crate::ask::mls`] and never
//! derived here:
//!
//! - [`MlsFacts::room`]: a vouch's presented entry names its room inside a
//!   blinded element, readable only from a disclosure this node holds
//!   (the Kernel: "this crate reads no leaf key and no suite");
//! - [`MlsFacts::leaves`]: the device keys the group's tree holds once a
//!   Commit is applied. Persist reads no MLS byte: the caller reads the group
//!   and says (the Kernel: "as the caller reads the group").
//!
//! The vouch's SIGNER is the device key (`Row::signer`); its author is the
//! member. Never the other way.

use super::k5::key_end::KeyEndRow;
use super::k5::mls::{CommitRow, LeafVouchRow};
use super::k5::seat::Obj;
use super::{Id, Key, Ms, PRow};
use ciris_verify_core::namespace_match::family_id;

/// The family prefix of a leaf vouch.
pub const P_LEAF_VOUCH: &str = "mls:leaf_vouch";
/// The family prefix of a Commit.
pub const P_COMMIT: &str = "mls:commit";
/// The family prefix of a KeyPackage.
pub const P_KEY_PACKAGE: &str = "mls:key_package";
/// The family prefix of a Welcome.
pub const P_WELCOME: &str = "mls:welcome";

/// What the MLS readings read off a row.
#[derive(Clone, Debug, Default)]
pub struct MlsFacts {
    /// The row is an `mls:leaf_vouch` (not a withdrawal of one).
    pub is_leaf_vouch: bool,
    /// The row is an `mls:commit`.
    pub is_commit: bool,
    /// On a vouch: its `author`, the member whose leaf it is.
    pub member: Option<Key>,
    /// On a vouch: the room its presented entry discloses. The READER's
    /// input ([`crate::ask::mls`]); never derived.
    pub room: Option<Obj<Id, Key>>,
    /// On a vouch: `valid_from`.
    pub from: Option<Ms>,
    /// On a vouch: `valid_until`.
    pub until: Option<Ms>,
    /// On a `withdraws` of a vouch: the vouch it names (`refs.target`).
    pub withdraws: Option<Id>,
    /// On a Commit: `refs.prev`.
    pub prev: Option<Id>,
    /// On a Commit: `refs.further_prev`.
    pub further_prev: Vec<Id>,
    /// On a Commit: the KeyPackage rows it spends (`refs.also.cites`).
    pub cites: Vec<Id>,
    /// On a Commit: the device keys of the group's tree once applied. The
    /// READER's input; never derived. `None`: not stated, so the Commit does
    /// not stand.
    pub leaves: Option<Vec<Key>>,
}

fn is_family(row: &PRow, prefix: &str) -> bool {
    row.family == family_id(prefix)
}

fn named(row: &PRow, role: &str) -> Vec<Id> {
    row.refs
        .iter()
        .filter(|n| n.role == role)
        .map(|n| n.row)
        .collect()
}

fn ms(row: &PRow, member: &str) -> Option<Ms> {
    row.payload
        .as_ref()
        .and_then(|p| p.get_text(member))
        .and_then(ciris_verify_core::cde::Value::as_i64)
}

/// The facts a row states of itself. The reader's inputs
/// ([`MlsFacts::room`], [`MlsFacts::leaves`]) are left as they are.
pub fn derive(row: &mut PRow) {
    let mut f = MlsFacts {
        room: row.mls.room.take(),
        leaves: row.mls.leaves.take(),
        ..MlsFacts::default()
    };
    if is_family(row, P_LEAF_VOUCH) {
        match row.row_type.as_str() {
            "withdraws" => {
                if let [one] = named(row, "target").as_slice() {
                    f.withdraws = Some(*one);
                }
            }
            "recants" => {}
            _ => {
                f.is_leaf_vouch = true;
                f.member = row.author.clone();
                f.from = ms(row, "valid_from");
                f.until = ms(row, "valid_until");
            }
        }
    } else if is_family(row, P_COMMIT) && row.row_type != "withdraws" && row.row_type != "recants" {
        f.is_commit = true;
        if let [one] = named(row, "prev").as_slice() {
            f.prev = Some(*one);
        }
        f.further_prev = named(row, "further_prev");
        f.cites = named(row, "also:cites");
    }
    row.mls = f;
}

impl LeafVouchRow for PRow {
    fn is_leaf_vouch(&self) -> bool {
        self.mls.is_leaf_vouch
    }
    fn vouch_member(&self) -> Option<&Key> {
        self.mls.member.as_ref()
    }
    fn vouch_room(&self) -> Option<Obj<Id, Key>> {
        self.mls.room.clone()
    }
    fn vouch_from(&self) -> Option<<Self as KeyEndRow>::T> {
        self.mls.from
    }
    fn vouch_until(&self) -> Option<<Self as KeyEndRow>::T> {
        self.mls.until
    }
    fn vouch_withdraws(&self) -> Option<&Id> {
        self.mls.withdraws.as_ref()
    }
}

impl CommitRow for PRow {
    fn is_commit(&self) -> bool {
        self.mls.is_commit
    }
    fn commit_prev(&self) -> Option<&Id> {
        self.mls.prev.as_ref()
    }
    fn commit_further_prev(&self) -> &[Id] {
        &self.mls.further_prev
    }
    fn commit_cites(&self) -> &[Id] {
        &self.mls.cites
    }
    fn commit_leaves(&self) -> Option<&[Key]> {
        self.mls.leaves.as_deref()
    }
}
