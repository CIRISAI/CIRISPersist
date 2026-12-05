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
use super::k5::mls::{CommitRow, LeafVouchRow, Mls, WelcomeRow};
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
    /// The row is an `mls:key_package` (not a withdrawal of one).
    pub is_key_package: bool,
    /// On a KeyPackage: its `suite` (CC M9, required).
    pub kp_suite: Option<u64>,
    /// On a KeyPackage: it states `last_resort: true` (CC M12).
    pub last_resort: bool,
    /// On a Commit: its `mls = {gen, suite}` (CC M5′, required).
    pub commit_mls: Option<Mls>,
    /// On a call group's Commit: its `call` (32 bytes, CC 2.6.1.11).
    pub call: Option<[u8; 32]>,
    /// On a Commit: its `evidence_refs` is non-empty (CC M7: the tree blob).
    pub names_tree: bool,
    /// On a `group:roster` version: its `mls = {gen, suite}`.
    pub version_mls: Option<Mls>,
    /// The row is a `membership:acceptance` placed as a row (not a withdrawal
    /// or recant of one): the Kernel's "acknowledged" start (CC 5.1).
    pub is_acceptance: bool,
    /// The row is an `mls:welcome`.
    pub is_welcome: bool,
    /// On a Welcome: the one Commit it cites (`refs.also.cites`).
    pub welcome_commit: Option<Id>,
    /// On a Welcome: the joiner, the row's `sub`.
    pub welcome_joiner: Option<Key>,
    /// On a Commit: the device keys of the group's tree once applied. The
    /// READER's input; never derived. `None`: not stated, so the Commit does
    /// not stand.
    pub leaves: Option<Vec<Key>>,
}

pub(crate) fn is_family(row: &PRow, prefix: &str) -> bool {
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

fn mls_of(v: &ciris_verify_core::cde::Value) -> Option<Mls> {
    let m = v.as_map()?;
    if m.len() != 2 {
        return None;
    }
    Some(Mls {
        gen: v.get_text("gen")?.as_u64()?,
        suite: v.get_text("suite")?.as_u64()?,
    })
}

fn member<'a>(row: &'a PRow, name: &str) -> Option<&'a ciris_verify_core::cde::Value> {
    row.payload.as_ref().and_then(|p| p.get_text(name))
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
        f.commit_mls = member(row, "mls").and_then(mls_of);
        f.call = member(row, "call")
            .and_then(ciris_verify_core::cde::Value::as_bytes)
            .and_then(|b| <[u8; 32]>::try_from(b).ok());
        f.names_tree = member(row, "evidence_refs")
            .and_then(ciris_verify_core::cde::Value::as_array)
            .is_some_and(|a| !a.is_empty());
    } else if is_family(row, P_KEY_PACKAGE)
        && row.row_type != "withdraws"
        && row.row_type != "recants"
    {
        f.is_key_package = true;
        f.kp_suite = member(row, "suite").and_then(ciris_verify_core::cde::Value::as_u64);
        f.last_resort = matches!(
            member(row, "last_resort"),
            Some(ciris_verify_core::cde::Value::Bool(true))
        );
    } else if is_family(row, P_WELCOME) && row.row_type != "withdraws" && row.row_type != "recants"
    {
        f.is_welcome = true;
        if let [one] = named(row, "also:cites").as_slice() {
            f.welcome_commit = Some(*one);
        }
        f.welcome_joiner = Some(row.sub.clone());
    } else if row.family.starts_with("membership:")
        && member(row, "dimension").and_then(ciris_verify_core::cde::Value::as_text)
            == Some("membership:acceptance:v1")
        && row.row_type != "withdraws"
        && row.row_type != "recants"
    {
        f.is_acceptance = true;
    } else if is_family(row, "group:roster") && row.row_type == "scores" {
        f.version_mls = member(row, "mls").and_then(mls_of);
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
    fn commit_mls(&self) -> Option<Mls> {
        self.mls.commit_mls
    }
    fn commit_call(&self) -> Option<[u8; 32]> {
        self.mls.call
    }
    fn key_package_suite(&self) -> Option<u64> {
        self.mls.kp_suite
    }
    fn is_key_package(&self) -> bool {
        self.mls.is_key_package
    }
    fn key_package_last_resort(&self) -> bool {
        self.mls.last_resort
    }
    fn commit_names_tree(&self) -> bool {
        self.mls.names_tree
    }
    fn version_mls(&self) -> Option<Mls> {
        self.mls.version_mls
    }
    fn is_acceptance(&self) -> bool {
        self.mls.is_acceptance
    }
}

impl WelcomeRow for PRow {
    fn is_welcome(&self) -> bool {
        self.mls.is_welcome
    }
    fn welcome_commit(&self) -> Option<&Id> {
        self.mls.welcome_commit.as_ref()
    }
    fn welcome_joiner(&self) -> Option<&Key> {
        self.mls.welcome_joiner.as_ref()
    }
}
