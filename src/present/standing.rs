//! `conferral::ConferralRow`, `standing::StandingRow` and
//! `trust_rows::TrustRow` for [`PRow`] (`WIRE_MAP.md` sections 6.2, 7.4,
//! 7.8, 7.9). Lane ROOT.
//!
//! [`derive`] fills [`StandingFacts`] once from the row's own bytes and a
//! [`StandingCtx`]. A kind that depends on what ANOTHER row is (6.2) takes
//! that fact as a `StandingCtx` input; nothing here reads a second row.
//!
//! Conventions: `dimension` is the payload member of that name, the full
//! scored dimension with its version (`membership:removal:v1`); a row with no
//! `dimension` (a `withdraws`) is read by row type.

use super::k5::{conferral, seat::Obj, standing};
use super::root;
use super::{Id, Key, PRow, Word};
use crate::federation::edition2::names::{single, Name};
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::{is_identity_ref, IDENTITY_REF_PREFIX};
use std::collections::BTreeMap;

/// The scope token that lets a deputy deputize onward.
pub const SUB_DELEGATION: &str = "sub_delegation";

/// What other rows say about this one, supplied by the caller. Every field
/// defaults to the "no" answer, which reads the row as `Other` where its
/// kind needs the fact.
#[derive(Clone, Debug, Default)]
pub struct StandingCtx {
    /// A `withdraws` whose target is the offer or the acceptance of the
    /// standing (conferral `End`).
    pub withdraws_target_is_standing: bool,
    /// A `withdraws` whose target is a `trust:confers` grant (standing
    /// `GrantEnd`, counted).
    pub withdraws_target_is_grant: bool,
    /// The HOLDER of the standing being read. A removal or resignation whose
    /// `sub` is this key is the holder's end (conferral `End`); of another
    /// member a removal is `Removal` and a resignation `Other`.
    pub holder: Option<Key>,
    /// The `receipter` key the offer names: its removal or resignation is
    /// conferral `ReceipterEnd`.
    pub receipter: Option<Key>,
    /// The grantee's own `membership:acceptance` again after its own
    /// withdrawal (conferral `Accept`).
    pub accepts_again: bool,
    /// A `membership:acceptance` replying to a grant whose author owns the
    /// key the grant names (standing `Acceptance`).
    pub acceptance_replies_to_grant: bool,
    /// A row signed in exercise of a standing, naming `refs.head`
    /// (conferral `Act`).
    pub exercises_standing: bool,
    /// N7: of an acceptance's cited rows, the one owner binding of the
    /// grantee's key at federation scope (`StandingRow::on`).
    pub owner_binding: Option<Id>,
    /// Group id text to the founding row id (G4, the 0.5.0 bridge): a
    /// destination, `on_behalf_of` or licence authority that names a group
    /// resolves here; unresolved reads as absent.
    pub groups: BTreeMap<String, Id>,
}

/// What the conferral and standing views read off a row, derived once.
#[derive(Clone, Debug)]
pub struct StandingFacts {
    /// `ConferralRow::kind`.
    pub conferral_kind: conferral::Kind,
    /// `StandingRow::kind`.
    pub standing_kind: standing::Kind,
    /// `head`: `refs.head`.
    pub head: Option<Id>,
    /// `ConferralRow::of`: one element of `refs.also.ack`.
    pub of: Option<Id>,
    /// `via`: `refs.also.under`.
    pub via: Option<Id>,
    /// `sub_delegation`: the token among `scope[]`.
    pub sub_delegation: bool,
    /// `lifts`.
    pub lifts: bool,
    /// `StandingRow::on`.
    pub on: Option<Id>,
    /// `StandingRow::cites`: every row under `refs.also.cites` of an
    /// acceptance.
    pub cites: Option<Vec<Id>>,
    /// `StandingRow::owner`: an owner-binding's `author`.
    pub owner: Option<Key>,
    /// `StandingRow::node`: an owner-binding's CWT `sub`.
    pub node: Option<Key>,
    /// `target`: a removal's `sub`.
    pub target: Option<Key>,
    /// `TrustRow::is_delegates_to`.
    pub is_delegates_to: bool,
    /// `TrustRow::bears`.
    pub bears: Option<Word>,
    /// `TrustRow::accepts_dst`.
    pub accepts_dst: Option<Obj<Id, Key>>,
    /// `TrustRow::on_behalf`.
    pub on_behalf: Option<Obj<Id, Key>>,
    /// `TrustRow::trust_classes`.
    pub trust_classes: Option<Vec<Word>>,
    /// `TrustRow::trust_depth`.
    pub trust_depth: Option<i64>,
    /// `TrustRow::licence_authority`.
    pub licence_authority: Option<Obj<Id, Key>>,
    /// `TrustRow::licence_class`.
    pub licence_class: Option<Word>,
}

impl Default for StandingFacts {
    fn default() -> Self {
        Self {
            conferral_kind: conferral::Kind::Other,
            standing_kind: standing::Kind::Other,
            head: None,
            of: None,
            via: None,
            sub_delegation: false,
            lifts: false,
            on: None,
            cites: None,
            owner: None,
            node: None,
            target: None,
            is_delegates_to: false,
            bears: None,
            accepts_dst: None,
            on_behalf: None,
            trust_classes: None,
            trust_depth: None,
            licence_authority: None,
            licence_class: None,
        }
    }
}

fn member<'a>(row: &'a PRow, k: &str) -> Option<&'a Value> {
    row.payload.as_ref()?.get_text(k)
}

fn is_dim(dim: Option<&str>, prefix: &str) -> bool {
    dim.is_some_and(|d| d.starts_with(prefix))
}

fn ids(row: &PRow, role: &str) -> Vec<Id> {
    row.refs
        .iter()
        .filter(|n: &&Name| n.role == role)
        .map(|n| n.row)
        .collect()
}

fn obj(s: &str, groups: &BTreeMap<String, Id>) -> Option<Obj<Id, Key>> {
    if is_identity_ref(s) {
        Some(Obj::Key(s.to_owned()))
    } else if s.starts_with("group-") {
        groups.get(s).copied().map(Obj::Row)
    } else {
        None
    }
}

/// Fill `row.standing` from the row alone and `ctx`. Idempotent. A receipt naming several acts sets
/// `of` and `on` to the first; [`split_acks`] gives one row per act.
pub fn derive(row: &mut PRow, ctx: &StandingCtx) {
    let dim = member(row, "dimension")
        .and_then(Value::as_text)
        .map(str::to_owned);
    let dim = dim.as_deref();
    let net = row.row_type == "withdraws";
    let ack = is_dim(dim, "act:ack:");
    let removal = is_dim(dim, "membership:removal:");
    let resignation = is_dim(dim, "membership:resignation:");
    let acceptance = is_dim(dim, "membership:acceptance:");
    let widening = is_dim(dim, "membership:widening:");
    // the member a removal or resignation concerns: its CWT `sub` (G16)
    let is_subject = |k: &Option<Key>| k.as_deref() == Some(row.sub.as_str());
    let binding = row.family.starts_with("ownership:");
    let roster = row.family == "group:roster";
    let head = single(&row.refs, "head");
    let acks = ids(row, "also:ack");
    let stands_on = single(&row.refs, "also:stands_on");
    let via = single(&row.refs, "also:under");
    let cites = ids(row, "also:cites");
    let target_ref = single(&row.refs, "target");
    let scope = member(row, "scope");
    let sub_delegation = scope
        .and_then(Value::as_array)
        .is_some_and(|a| a.iter().any(|t| t.as_text() == Some(SUB_DELEGATION)));

    // 6.2, conferral
    let conferral_kind = if ack {
        conferral::Kind::Receipt
    } else if net {
        if ctx.withdraws_target_is_standing {
            conferral::Kind::End
        } else {
            conferral::Kind::Other
        }
    } else if resignation {
        // a member's own end: the holder's is the standing's End, the
        // receipter's its ReceipterEnd, anyone else's concerns this standing
        // not at all
        if is_subject(&ctx.holder) {
            conferral::Kind::End
        } else if is_subject(&ctx.receipter) {
            conferral::Kind::ReceipterEnd
        } else {
            conferral::Kind::Other
        }
    } else if removal {
        // Ruled by the Constitution 2026-11-29: a removal is a roster event,
        // not a version (the Head is the group:roster version that covers it).
        if is_subject(&ctx.receipter) {
            conferral::Kind::ReceipterEnd
        } else if is_subject(&ctx.holder) {
            conferral::Kind::End
        } else {
            conferral::Kind::Removal
        }
    } else if acceptance && ctx.accepts_again {
        conferral::Kind::Accept
    } else if roster || binding || widening {
        conferral::Kind::Head
    } else if head.is_some() && ctx.exercises_standing {
        conferral::Kind::Act
    } else {
        conferral::Kind::Other
    };

    // 6.2, standing
    let standing_kind = if binding {
        standing::Kind::Binding
    } else if ack {
        standing::Kind::Receipt
    } else if net {
        if ctx.withdraws_target_is_grant && row.author.is_none() {
            standing::Kind::GrantEnd
        } else {
            standing::Kind::Other
        }
    } else if removal && is_identity_ref(&row.sub) {
        standing::Kind::Removal
    } else if acceptance && ctx.acceptance_replies_to_grant {
        standing::Kind::Acceptance
    } else if stands_on.is_some() || (via.is_some() && head.is_some()) {
        standing::Kind::Act
    } else {
        standing::Kind::Other
    };

    // 7.9 `on`
    let on = match standing_kind {
        standing::Kind::Act => stands_on,
        standing::Kind::Receipt => acks.first().copied(),
        standing::Kind::Acceptance => ctx.owner_binding,
        // G28: a re-binding names the binding it ends under refs.target
        standing::Kind::Binding => target_ref,
        _ => None,
    };

    let key_of_sub = |s: &str| is_identity_ref(s).then(|| s.to_owned());
    let trust_classes = member(row, "trust_classes")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|t| t.as_text().map(str::to_owned))
                .collect()
        });
    let licence_authority = dim
        .filter(|d| d.starts_with("licensure:"))
        .and_then(|d| d.split(':').nth(1))
        .and_then(|a| {
            if a.starts_with("group-") {
                obj(a, &ctx.groups)
            } else {
                // a bare thumbprint: the identity reference less its prefix
                obj(&format!("{IDENTITY_REF_PREFIX}{a}"), &ctx.groups)
            }
        });
    let accepts = dim == Some(root::ACCEPTS_DIMENSION);
    let sub = row.sub.clone();

    let f = StandingFacts {
        conferral_kind,
        standing_kind,
        head,
        of: acks.first().copied(),
        via,
        sub_delegation,
        lifts: member(row, "lifts").is_some_and(|v| matches!(v, Value::Bool(true))),
        on,
        cites: acceptance.then_some(cites),
        owner: if binding { row.author.clone() } else { None },
        node: if binding { key_of_sub(&sub) } else { None },
        target: if removal { key_of_sub(&sub) } else { None },
        is_delegates_to: row.row_type == root::DELEGATES_TO,
        bears: dim.map(str::to_owned),
        accepts_dst: if accepts {
            obj(&sub, &ctx.groups)
        } else {
            None
        },
        on_behalf: member(row, "on_behalf_of")
            .and_then(Value::as_text)
            .and_then(|g| obj(g, &ctx.groups)),
        trust_classes,
        trust_depth: member(row, "trust_depth").and_then(Value::as_i64),
        licence_authority,
        licence_class: member(row, "class")
            .and_then(Value::as_text)
            .map(str::to_owned),
    };
    row.standing = f;
}

/// One crate row per act a receipt acknowledges (ADOPTING, Receipts), each
/// under the wire row's own id. Call [`derive`] first. A row that
/// acknowledges fewer than two acts is returned as it is.
#[must_use]
pub fn split_acks(row: &PRow) -> Vec<PRow> {
    let acks = ids(row, "also:ack");
    if acks.len() < 2 {
        return vec![row.clone()];
    }
    acks.into_iter()
        .map(|a| {
            let mut r = row.clone();
            r.standing.of = Some(a);
            if r.standing.standing_kind == standing::Kind::Receipt {
                r.standing.on = Some(a);
            }
            r
        })
        .collect()
}

impl conferral::ConferralRow for PRow {
    type Id = Id;
    type Key = Key;
    fn id(&self) -> &Id {
        &self.id
    }
    fn kind(&self) -> conferral::Kind {
        self.standing.conferral_kind
    }
    fn signer(&self) -> &Key {
        &self.signer
    }
    fn head(&self) -> Option<&Id> {
        self.standing.head.as_ref()
    }
    fn of(&self) -> Option<&Id> {
        self.standing.of.as_ref()
    }
    fn target(&self) -> Option<&Key> {
        self.standing.target.as_ref()
    }
    fn via(&self) -> Option<&Id> {
        self.standing.via.as_ref()
    }
    fn sub_delegation(&self) -> bool {
        self.standing.sub_delegation
    }
    fn lifts(&self) -> bool {
        self.standing.lifts
    }
}

impl standing::StandingRow for PRow {
    type Id = Id;
    type Key = Key;
    fn id(&self) -> &Id {
        &self.id
    }
    fn kind(&self) -> standing::Kind {
        self.standing.standing_kind
    }
    fn signer(&self) -> &Key {
        &self.signer
    }
    fn head(&self) -> Option<&Id> {
        self.standing.head.as_ref()
    }
    fn on(&self) -> Option<&Id> {
        self.standing.on.as_ref()
    }
    fn cites(&self) -> Option<&[Id]> {
        self.standing.cites.as_deref()
    }
    fn node(&self) -> Option<&Key> {
        self.standing.node.as_ref()
    }
    fn owner(&self) -> Option<&Key> {
        self.standing.owner.as_ref()
    }
    fn target(&self) -> Option<&Key> {
        self.standing.target.as_ref()
    }
    fn lifts(&self) -> bool {
        self.standing.lifts
    }
    fn via(&self) -> Option<&Id> {
        self.standing.via.as_ref()
    }
    fn sub_delegation(&self) -> bool {
        self.standing.sub_delegation
    }
}

impl super::k5::trust_rows::TrustRow for PRow {
    fn is_delegates_to(&self) -> bool {
        self.standing.is_delegates_to
    }
    fn bears(&self) -> Option<&Word> {
        self.standing.bears.as_ref()
    }
    fn accepts_dst(&self) -> Option<Obj<Id, Key>> {
        self.standing.accepts_dst.clone()
    }
    fn on_behalf(&self) -> Option<Obj<Id, Key>> {
        self.standing.on_behalf.clone()
    }
    fn trust_classes(&self) -> Option<&[Word]> {
        self.standing.trust_classes.as_deref()
    }
    fn trust_depth(&self) -> Option<i64> {
        self.standing.trust_depth
    }
    fn licence_authority(&self) -> Option<Obj<Id, Key>> {
        self.standing.licence_authority.clone()
    }
    fn licence_class(&self) -> Option<&Word> {
        self.standing.licence_class.as_ref()
    }
}
