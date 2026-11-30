//! `seat::SeatRow` for [`PRow`] (`WIRE_MAP.md` sections 6.1 and 7.2). Lane SEAT.
//!
//! [`derive`] reads ONE row (its raw fields, its payload, its refs, its
//! voices) and fills [`SeatFacts`]; the trait methods only read the facts.
//! Whatever the wire map marks as coming from elsewhere (a **T** table cell, a
//! **D** over other rows, a group id's founding row, the 0.5.0 bridge's
//! withdrawal targets) is an input the caller supplies in [`SeatCtx`]; this
//! file computes none of it and states no rule.
//!
//! The election's opening family `ballot:moderator_opening` is named by the
//! Constitution (2026-11-29) and is not in the registry at bd4337d; the close
//! is shut at the door until the registry carries it. The mapping below is
//! built now and stays unreachable until then. The acts table
//! (`governance_policy_acts.tsv`) has the row `election_open  moderate
//! community  election_open  fixed`, so the opening's policy word is that
//! fixed row (a ctx `policy` still wins).
//!
//! A row the crate wants as SEVERAL crate rows sharing one id (a `scope[]` of
//! several duty tokens, G18; an `act:ack` naming several acts) is split by
//! [`split_scopes`] and [`split_acks`] after `derive`.

use super::k5::seat::{Conf, Obj, SeatKind};
use super::{Id, Key, PRow, Word};
use crate::federation::edition2::names::Name;
use ciris_verify_core::cde::Value;
use ciris_verify_core::namespace_match::family_id;

// ---------------------------------------------------------------------------
// Wire spellings used here. Each is a family prefix of the registry, a leaf, a
// scope word or a payload member the wire map names (WIRE_MAP.md 2, 6.1, 7.2).
// ---------------------------------------------------------------------------

const P_ROSTER: &str = "group:roster";
const P_MEMBERSHIP: &str = "membership:{stage}";
const P_DELEGATES: &str = "self:delegates_to";
const P_OWNERSHIP: &str = "ownership:{relation}:{target_kind}:{version}";
const P_KEY_RECORD: &str = "key:record";
const P_KEY_REVOCATION: &str = "key:revocation";
const P_OCCURRENCE: &str = "identity:occurrence";
const P_OCCURRENCE_REVOCATION: &str = "identity:occurrence_revocation";
const P_ACK: &str = "act:ack";
const P_BALLOT: &str = "ballot:moderator";
const P_BALLOT_ACCEPTANCE: &str = "ballot:moderator_acceptance";
const P_BALLOT_OPENING: &str = "ballot:moderator_opening";
const P_QUARANTINE: &str = "quarantine:{state}";
const P_SLASHING: &str = "slashing:{outcome}";
const P_TAKEDOWN: &str = "takedown_notice:{basis}";
const P_RECONSIDERATION: &str = "reconsideration:{grounds}";

const ROLE_HEAD: &str = "head";
const ROLE_FURTHER_HEADS: &str = "further_heads";
const ROLE_ANSWERS: &str = "answers";
const ROLE_TARGET: &str = "target";
const ROLE_ACK: &str = "also:ack";
const ROLE_CITES: &str = "also:cites";
const ROLE_UNDER: &str = "also:under";
const ROLE_STANDS_ON: &str = "also:stands_on";

const SCOPE_MEMBER: &str = "member";
const SCOPE_AGENT: &str = "agent";
const SCOPE_FOUNDER: &str = "founder";
const SCOPE_RECORD: &str = "record";
const SCOPE_OWNER: &str = "owner";
const SCOPE_REGISTERED: &str = "registered";
const SCOPE_KEY: &str = "key";
const SCOPE_MODERATE: &str = "moderate";
const SUB_DELEGATION: &str = "sub_delegation";
const POLICY_MODERATOR_ELECTION: &str = "moderator_election";
const POLICY_ELECTION_OPEN: &str = "election_open";
const SUBKIND_INFRASTRUCTURE: &str = "infrastructure";

/// A counted `withdraws` read as an `Unseat` takes the TARGET row's cells
/// (`WIRE_MAP.md` G10): the target is another row, so the caller supplies them.
#[derive(Clone, Debug, Default)]
pub struct TargetSeat {
    /// The target's `to`.
    pub to: Vec<Key>,
    /// The target's scope.
    pub scope: Option<Word>,
    /// The target's object.
    pub obj: Option<Obj<Id, Key>>,
}

/// A group id (`group-...`) resolved to its founding version's row id.
pub type GroupResolver<'a> = &'a dyn Fn(&str) -> Option<Id>;

/// What this lane must not compute: inputs the wire map marks as coming from
/// elsewhere. Every field is optional; an absent input leaves the accessor at
/// the trait's "absent" value. Each field names the crate function that
/// produces the fact; a persist-written producer would be a rule written here.
#[derive(Default)]
pub struct SeatCtx<'a> {
    /// A group id (`group-...`) to the row id of its founding version [G4].
    /// Producer: `seat::group_of` over the held founding rows (resolves only
    /// where exactly one founding row is held under the id).
    pub resolve_group: Option<GroupResolver<'a>>,
    /// The subject key's `key:record` `identity_type` contains `agent`, in the
    /// record covering the admission's instant [G17]. Producer: the key lane's
    /// record cover (`key_end` records over the held `key:record` rows); the
    /// crate has no single function, so it is read off the covering record.
    pub subject_is_agent: bool,
    /// The row an acceptance answers is a grant (`self:delegates_to`,
    /// `trust:confers`) [G7]. Producer: the answered row's family, read from
    /// the held row it names under `refs.answers` (a lookup, no rule).
    pub answered_is_grant: bool,
    /// The row a `membership:decline` answers (`refs.answers`) is an election
    /// opening (`SeatKind::ElectionOpen`) rather than an ordinary offer.
    /// Producer: the answered row's kind, a lookup of the held row.
    pub answered_is_election_opening: bool,
    /// A resignation's derived targets, one per stay [G9]: the member's own
    /// acceptance of each stay standing at the head the resignation names.
    /// Producer: the seat walk (`Seats` over the rows concluded at that head).
    /// NEEDS A RULE: no single crate function is named for it.
    pub resignation_targets: Vec<Id>,
    /// The scope a single-statement `withdraws` carries (a founder laying
    /// down one duty, [N2]); the payload member's name is not yet in the text.
    /// Producer: none until the text names the member.
    pub withdraw_scope: Option<Word>,
    /// A counted `withdraws`'s target cells [G10]. Producer: the target row's
    /// own presented `to`/`scope`/`obj` (the held target row).
    pub target_seat: Option<TargetSeat>,
    /// A reader's row over a room naming a head [G11]: the room. Producer:
    /// `head`'s group of the head the row names (`seat::group_of`).
    pub reader_ack_room: Option<Obj<Id, Key>>,
    /// A counted receipt's heads per act [N10]: each named act's own head.
    /// Producer: the crate's head reading of each act (`seat::Seats::tips`).
    pub receipt_heads: Vec<(Id, Vec<Id>)>,
    /// A takedown notice's `of()`: the attestation `content_sha256` binds
    /// [G22]. Producer: a lookup of held rows by content hash.
    pub takedown_of: Option<Id>,
    /// An authored `delegates_to` stands under the signer's own live seat.
    /// Producer: `Seats::holders` over the signer's seat. NEEDS A RULE.
    pub under_own_live_seat: bool,
    /// A key rotation's `(old key, new key)` for `SeatRow::rotates`. Producer:
    /// the key lane's `RecordFacts` (`succ_of`, `key`) after `keys::derive`.
    pub rotation: Option<(Key, Key)>,
    /// `policy` (**T**). Producer: `seat::policy_for` over `seat::act_of`.
    pub policy: Option<Word>,
    /// `counted` (**T**). Producer: `seat::act_of` and the policy row.
    pub counted: Option<Word>,
    /// `over` (**T**). Producer: `seat::act_of` and the policy row.
    pub over: Option<Obj<Id, Key>>,
    /// `need` (**T**). Producer: the policy row (`seat::policy_for`).
    pub need: Option<usize>,
    /// `regime` (**D**): the protocol in force and the act's policy as one
    /// value. Producer: `seat::protocol_of` with `seat::policy_for`.
    pub regime: Option<Word>,
}

/// What the seat view reads off a row, derived once by [`derive`].
#[derive(Clone, Debug)]
pub struct SeatFacts {
    /// `seat_kind`.
    pub kind: SeatKind,
    /// `to`.
    pub to: Vec<Key>,
    /// `scope`.
    pub scope: Option<Word>,
    /// Every duty token of a `delegates_to` `scope[]` (less `sub_delegation`).
    pub scope_tokens: Vec<Word>,
    /// `obj`.
    pub obj: Option<Obj<Id, Key>>,
    /// `conf`.
    pub conf: Option<Conf>,
    /// `under`.
    pub under: Option<Id>,
    /// `cosigners`.
    pub cosigners: Vec<Key>,
    /// `subjects`.
    pub subjects: Vec<Key>,
    /// `sub`.
    pub sub: bool,
    /// `head`.
    pub head: Vec<Id>,
    /// `consensus_protocol`.
    pub consensus_protocol: Option<Word>,
    /// `cohort_subkind`.
    pub cohort_subkind: Option<Word>,
    /// `group_kind`.
    pub group_kind: Option<Word>,
    /// `official`.
    pub official: Option<Key>,
    /// `overseen_by`.
    pub overseen_by: Option<Id>,
    /// `family_param`.
    pub family_param: Option<Word>,
    /// `outcome`.
    pub outcome: Option<Word>,
    /// `agent_registration`.
    pub agent_registration: bool,
    /// `target_key`.
    pub target_key: Option<Key>,
    /// `protocol_entrenched`.
    pub protocol_entrenched: Option<bool>,
    /// `admission_quorum_basis`.
    pub admission_quorum_basis: Option<Word>,
    /// `dissolves`.
    pub dissolves: bool,
    /// `bundle`.
    pub bundle: Option<Id>,
    /// `role`.
    pub role: Option<Word>,
    /// `regime`.
    pub regime: Option<Word>,
    /// `lifts`.
    pub lifts: bool,
    /// `policy`.
    pub policy: Option<Word>,
    /// `counted`.
    pub counted: Option<Word>,
    /// `over`.
    pub over: Option<Obj<Id, Key>>,
    /// `need`.
    pub need: Option<usize>,
    /// `of`.
    pub of_row: Option<Id>,
    /// `target`.
    pub target: Option<Id>,
    /// `cites`.
    pub cites: Vec<Id>,
    /// `duties`.
    pub duties: Vec<Word>,
    /// `duty_holders`.
    pub duty_holders: Vec<(Word, Vec<Key>)>,
    /// `merge`.
    pub merge: bool,
    /// `merge_members`.
    pub merge_members: Vec<Key>,
    /// `weights`.
    pub weights: Vec<(Key, u64)>,
    /// `ranking`.
    pub ranking: Vec<Key>,
    /// `signing_key`.
    pub signing_key: Option<Key>,
    /// `room`.
    pub room: Option<Obj<Id, Key>>,
    /// `licence_classes`.
    pub licence_classes: Option<Vec<(Word, bool)>>,
    /// `declared_cohort`.
    pub declared_cohort: Option<Word>,
    /// `private_room`.
    pub private_room: bool,
    /// `rotates`.
    pub rotates: Option<(Key, Key)>,
    /// Per-act heads of a counted receipt, for `split_acks`.
    pub ack_heads: Vec<(Id, Vec<Id>)>,
    /// Resignation targets, for `split_resignations`.
    pub resign_targets: Vec<Id>,
}

impl Default for SeatFacts {
    fn default() -> Self {
        SeatFacts {
            kind: SeatKind::Other,
            to: Vec::new(),
            scope: None,
            scope_tokens: Vec::new(),
            obj: None,
            conf: None,
            under: None,
            cosigners: Vec::new(),
            subjects: Vec::new(),
            sub: false,
            head: Vec::new(),
            consensus_protocol: None,
            cohort_subkind: None,
            group_kind: None,
            official: None,
            overseen_by: None,
            family_param: None,
            outcome: None,
            agent_registration: false,
            target_key: None,
            protocol_entrenched: None,
            admission_quorum_basis: None,
            dissolves: false,
            bundle: None,
            role: None,
            regime: None,
            lifts: false,
            policy: None,
            counted: None,
            over: None,
            need: None,
            of_row: None,
            target: None,
            cites: Vec::new(),
            duties: Vec::new(),
            duty_holders: Vec::new(),
            merge: false,
            merge_members: Vec::new(),
            weights: Vec::new(),
            ranking: Vec::new(),
            signing_key: None,
            room: None,
            licence_classes: None,
            declared_cohort: None,
            private_room: false,
            rotates: None,
            ack_heads: Vec::new(),
            resign_targets: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Payload readers (no rule: a member read as the wire states it).
// ---------------------------------------------------------------------------

fn member<'v>(p: &'v Value, name: &str) -> Option<&'v Value> {
    p.get_text(name)
}

fn text_of(p: &Value, name: &str) -> Option<String> {
    member(p, name)?.as_text().map(str::to_owned)
}

fn bool_of(p: &Value, name: &str) -> Option<bool> {
    match member(p, name)? {
        Value::Bool(b) => Some(*b),
        _ => None,
    }
}

fn texts_of(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_text)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn ids_of(names: &[Name], role: &str) -> Vec<Id> {
    names
        .iter()
        .filter(|n| n.role == role)
        .map(|n| n.row)
        .collect()
}

fn one_of(names: &[Name], role: &str) -> Option<Id> {
    let v = ids_of(names, role);
    match v.as_slice() {
        [one] => Some(*one),
        _ => None,
    }
}

fn is_family(row: &PRow, prefix: &str) -> bool {
    row.family == family_id(prefix)
}

/// `dimension` split on `:`.
fn dimension_segment(p: &Value, at: usize) -> Option<String> {
    let d = member(p, "dimension")?.as_text()?;
    d.split(':').nth(at).map(str::to_owned)
}

fn members_of(p: &Value) -> Vec<(Key, Option<String>)> {
    member(p, "members")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|m| {
                    let key = m.get_text("key")?.as_text()?.to_owned();
                    let role = m
                        .get_text("role")
                        .and_then(Value::as_text)
                        .map(str::to_owned);
                    Some((key, role))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn group_obj(_row: &PRow, ctx: &SeatCtx<'_>, group: &str) -> Option<Obj<Id, Key>> {
    let f = ctx.resolve_group?;
    f(group).map(Obj::Row)
}

fn counted(row: &PRow) -> bool {
    row.author.is_none()
}

// ---------------------------------------------------------------------------
// derive
// ---------------------------------------------------------------------------

/// Fill `row.seat` from the row's own bytes and the caller's inputs.
pub fn derive(row: &mut PRow, ctx: &SeatCtx<'_>) {
    let facts = facts_of(row, ctx);
    row.seat = facts;
}

fn facts_of(row: &PRow, ctx: &SeatCtx<'_>) -> SeatFacts {
    let mut f = SeatFacts::default();
    let empty = Value::Null;
    let p = row.payload.as_ref().unwrap_or(&empty);

    // Common cells: voices, refs, the table cells the caller supplies.
    let mut cos: Vec<Key> = row
        .voices
        .iter()
        .map(|v| v.key.clone())
        .filter(|k| *k != row.signer)
        .collect();
    cos.sort();
    cos.dedup();
    f.cosigners = cos;
    f.head = ids_of(&row.refs, ROLE_HEAD)
        .into_iter()
        .chain(ids_of(&row.refs, ROLE_FURTHER_HEADS))
        .collect();
    f.under = one_of(&row.refs, ROLE_UNDER);
    f.cites = ids_of(&row.refs, ROLE_CITES);
    f.subjects = texts_of(member(p, "subject_key_ids"));
    f.lifts = bool_of(p, "lifts") == Some(true);
    f.regime = ctx.regime.clone();
    // PROVISIONAL (asked Kernel 2026-11-29): the exact shape of `rotates`.
    f.rotates = ctx.rotation.clone();
    f.policy = ctx.policy.clone();
    f.counted = ctx.counted.clone();
    f.over = ctx.over.clone();
    f.need = ctx.need;
    // The signing key: a counted statement is already the key that signed.
    f.signing_key = if counted(row) {
        None
    } else {
        Some(row.signer.clone())
    };

    match row.row_type.as_str() {
        "withdraws" => withdraws(row, ctx, &mut f),
        "recants" => {}
        _ => by_family(row, ctx, p, &mut f),
    }

    // A reader's acknowledgement (G11) is read off any row the reader signs
    // over a room: the caller names the room; the row is otherwise Other.
    if let Some(room) = &ctx.reader_ack_room {
        if f.kind == SeatKind::Other {
            f.kind = SeatKind::Ack;
            f.room = Some(room.clone());
        }
    }
    f
}

fn withdraws(row: &PRow, ctx: &SeatCtx<'_>, f: &mut SeatFacts) {
    f.target = one_of(&row.refs, ROLE_TARGET);
    if counted(row) {
        f.kind = SeatKind::Unseat;
        f.conf = Some(Conf::Group);
        if let Some(t) = &ctx.target_seat {
            f.to = t.to.clone();
            f.scope = t.scope.clone();
            f.obj = t.obj.clone();
        }
    } else {
        f.kind = SeatKind::Withdraw;
        f.scope = ctx.withdraw_scope.clone();
    }
}

#[allow(clippy::too_many_lines)]
fn by_family(row: &PRow, ctx: &SeatCtx<'_>, p: &Value, f: &mut SeatFacts) {
    if is_family(row, P_ROSTER) {
        roster(row, ctx, p, f);
    } else if is_family(row, P_MEMBERSHIP) {
        membership(row, ctx, p, f);
    } else if is_family(row, P_DELEGATES) {
        delegates(row, ctx, p, f);
    } else if is_family(row, P_OWNERSHIP) {
        f.kind = SeatKind::Offer;
        f.scope = Some(SCOPE_OWNER.into());
        // The owner seat's holder is the OWNER; the node is the object and
        // the signer (the kernel's own binding: signer node, `to` [owner],
        // owner a cosigner). Kernel asked 2026-11-29: `author` or the owner
        // statement's kid.
        // PROVISIONAL (asked Kernel 2026-11-29): `to` is `author`, or the
        // owner statement's kid.
        f.to = row.author.iter().cloned().collect();
        f.obj = Some(Obj::Key(row.sub.clone()));
        // PROVISIONAL (asked Kernel 2026-11-29): conf on own-key rows.
        f.conf = Some(Conf::Own);
    } else if is_family(row, P_KEY_RECORD) {
        f.kind = SeatKind::Offer;
        // PROVISIONAL (asked Kernel 2026-11-29): conf on own-key rows.
        f.conf = Some(Conf::Own);
        f.scope = Some(SCOPE_REGISTERED.into());
        f.to = vec![row.sub.clone()];
        f.obj = Some(Obj::Key(row.sub.clone()));
        f.agent_registration = texts_of(member(p, "identity_type"))
            .iter()
            .any(|t| t == "agent");
    } else if is_family(row, P_KEY_REVOCATION) {
        // By the key itself only; another's revocation is the key lane's.
        if row.signer == row.sub {
            f.kind = SeatKind::Unseat;
            // PROVISIONAL (asked Kernel 2026-11-29): conf on own-key rows.
            f.conf = Some(Conf::Own);
            f.scope = Some(SCOPE_REGISTERED.into());
            f.to = vec![row.sub.clone()];
            f.obj = Some(Obj::Key(row.sub.clone()));
        }
    } else if is_family(row, P_OCCURRENCE) || is_family(row, P_OCCURRENCE_REVOCATION) {
        f.kind = if is_family(row, P_OCCURRENCE) {
            SeatKind::Offer
        } else {
            SeatKind::Unseat
        };
        // PROVISIONAL (asked Kernel 2026-11-29): the self roster's founding row, object and device-key scope.
        f.scope = Some(SCOPE_KEY.into());
        f.to = text_of(p, "occurrence_key_id").into_iter().collect();
        f.obj = text_of(p, "identity_key_id").map(Obj::Key);
        // PROVISIONAL (asked Kernel 2026-11-29): conf on own-key rows.
        f.conf = Some(if counted(row) { Conf::Group } else { Conf::Own });
    } else if is_family(row, P_ACK) {
        f.kind = SeatKind::Ack;
        let acts = ids_of(&row.refs, ROLE_ACK);
        if let [one] = acts.as_slice() {
            f.of_row = Some(*one);
        }
        f.ack_heads = ctx
            .receipt_heads
            .iter()
            .filter(|(a, _)| acts.contains(a))
            .cloned()
            .collect();
        if counted(row) {
            f.conf = Some(Conf::Group);
            f.obj = group_obj(row, ctx, &row.sub);
            // N10: each act is read at its own head; a row naming one act
            // carries that act's heads, several are split by `split_acks`.
            if f.head.is_empty() && acts.len() == 1 {
                f.head = f
                    .ack_heads
                    .first()
                    .map(|(_, h)| h.clone())
                    .unwrap_or_default();
            }
        }
    } else if is_family(row, P_BALLOT_OPENING) {
        // A counted row over the room; the election's id is its row id.
        f.kind = SeatKind::ElectionOpen;
        f.conf = Some(Conf::Group);
        if f.policy.is_none() {
            f.policy = Some(POLICY_ELECTION_OPEN.into());
        }
        // PROVISIONAL (asked Kernel 2026-11-29): the room is the row's `sub`.
        f.obj = group_obj(row, ctx, &row.sub);
        // It names the ONE seat end it is of under `refs.also.cites`; zero or
        // several: `cites()` stays empty, so the opening concludes nothing.
        if f.cites.len() != 1 {
            f.cites.clear();
        }
    } else if is_family(row, P_BALLOT) {
        f.kind = SeatKind::Ballot;
        f.ranking = texts_of(member(p, "ranks"));
        f.of_row = one_of(&row.refs, ROLE_ANSWERS);
    } else if is_family(row, P_BALLOT_ACCEPTANCE) {
        f.kind = SeatKind::Offer;
        f.scope = Some(SCOPE_MODERATE.into());
        f.conf = Some(Conf::Group);
        f.to = vec![row.signer.clone()];
        if f.policy.is_none() {
            f.policy = Some(POLICY_MODERATOR_ELECTION.into());
        }
        // `of()` the opening; `cites()` (already read) each ballot,
        // withdrawal and decline it counts.
        f.of_row = one_of(&row.refs, ROLE_ANSWERS);
    } else if is_family(row, P_QUARANTINE) {
        f.kind = SeatKind::Quarantine;
        param_row(row, p, f, 1);
        f.target_key = Some(row.sub.clone());
        f.target = one_of(&row.refs, ROLE_TARGET);
    } else if is_family(row, P_SLASHING) {
        f.kind = SeatKind::Slashing;
        param_row(row, p, f, 1);
        // On `slashing:{outcome}` the outcome is the `{outcome}` segment.
        f.outcome = f.family_param.clone();
        f.target_key = Some(row.sub.clone());
    } else if is_family(row, P_TAKEDOWN) {
        f.kind = SeatKind::TakedownNotice;
        param_row(row, p, f, 1);
        f.of_row = ctx.takedown_of;
    } else if is_family(row, P_RECONSIDERATION) {
        f.kind = SeatKind::Reconsideration;
        param_row(row, p, f, 1);
        f.outcome = text_of(p, "outcome");
    }
}

fn param_row(_row: &PRow, p: &Value, f: &mut SeatFacts, at: usize) {
    f.family_param = dimension_segment(p, at);
}

fn roster(row: &PRow, ctx: &SeatCtx<'_>, p: &Value, f: &mut SeatFacts) {
    f.kind = SeatKind::Offer;
    f.consensus_protocol = text_of(p, "consensus_protocol");
    f.group_kind = text_of(p, "group_kind");
    f.cohort_subkind = member(p, "cohort_subkind")
        .and_then(Value::as_text)
        .map(str::to_owned);
    f.protocol_entrenched = member(p, "consensus_protocol_entrenched").and_then(|v| match v {
        Value::Bool(b) => Some(*b),
        _ => None,
    });
    f.dissolves = member(p, "dissolved_at").is_some();
    f.admission_quorum_basis = member(p, "cohort_subkind_payload")
        .and_then(|v| v.get_text("infrastructure_constraint"))
        .and_then(|v| v.get_text("admission_quorum_basis"))
        .and_then(Value::as_text)
        .map(str::to_owned);
    f.declared_cohort = member(p, "declared_cohort")
        .and_then(Value::as_text)
        .map(str::to_owned);
    // Exactly one entry, else None: a wrong pick lets that key's countersign
    // decide an act with no end cutting it (crate seat.rs:2326, :2368); which
    // role the text means with several entries is with the Constitution.
    f.official = member(p, "designated_officials")
        .and_then(Value::as_map)
        .and_then(|m| match m {
            [(_, v)] => v.as_text().map(str::to_owned),
            _ => None,
        });
    f.duties = texts_of(member(p, "policy").and_then(|pol| pol.get_text("duties")));
    let roster_members = members_of(p);
    let first = ids_of(&row.refs, ROLE_HEAD).is_empty();
    if first {
        f.conf = Some(Conf::Own);
        f.obj = Some(Obj::Row(row.id));
        f.scope = Some(
            if f.cohort_subkind.as_deref() == Some(SUBKIND_INFRASTRUCTURE) {
                SCOPE_FOUNDER
            } else {
                SCOPE_MEMBER
            }
            .into(),
        );
        f.to = roster_members.iter().map(|(k, _)| k.clone()).collect();
        f.private_room = text_of(p, "membership").as_deref() == Some("private");
        f.duty_holders = member(p, "duty_holders")
            .and_then(Value::as_map)
            .map(|m| {
                m.iter()
                    .filter_map(|(d, ks)| Some((d.as_text()?.to_owned(), texts_of(Some(ks)))))
                    .collect()
            })
            .unwrap_or_default();
    } else {
        f.conf = Some(Conf::Group);
        // A merge (two or more heads) seats its members in the row's own
        // scope, which the crate reads as `member`; one head is a change of
        // the record.
        let merge = f.head.len() >= 2;
        f.scope = Some(if merge { SCOPE_MEMBER } else { SCOPE_RECORD }.into());
        f.obj = text_of(p, "group").and_then(|g| group_obj(row, ctx, &g));
        if !merge {
            // A founders' amendment: scope `record`, role `founder`, `to`
            // every key the version names with role `founder`.
            let founders: Vec<Key> = roster_members
                .iter()
                .filter(|(_, r)| r.as_deref() == Some(SCOPE_FOUNDER))
                .map(|(k, _)| k.clone())
                .collect();
            if !founders.is_empty() {
                f.role = Some(SCOPE_FOUNDER.into());
                f.to = founders;
            }
        }
        if merge {
            f.merge = true;
            f.merge_members = roster_members.iter().map(|(k, _)| k.clone()).collect();
            f.to = f.merge_members.clone();
        }
    }
}

fn membership(row: &PRow, ctx: &SeatCtx<'_>, p: &Value, f: &mut SeatFacts) {
    let leaf = dimension_segment(p, 1);
    let group = text_of(p, "group");
    let group_obj_ = group.as_deref().and_then(|g| group_obj(row, ctx, g));
    match leaf.as_deref() {
        Some("widening") | Some("removal") => {
            let widening = leaf.as_deref() == Some("widening");
            f.kind = if widening {
                SeatKind::Offer
            } else {
                SeatKind::Unseat
            };
            f.conf = Some(Conf::Group);
            f.to = text_of(p, "member").into_iter().collect();
            f.scope = Some(
                if ctx.subject_is_agent {
                    SCOPE_AGENT
                } else {
                    SCOPE_MEMBER
                }
                .into(),
            );
            f.obj = group_obj_;
            if widening {
                f.role = text_of(p, "role");
                // The grant the widening stands on (N3); the bundle is that
                // grant's `refs.head`, which the root lane reads.
                f.bundle = one_of(&row.refs, ROLE_STANDS_ON);
            }
        }
        Some("acceptance") => {
            f.kind = SeatKind::Accept;
            f.scope = Some(text_of(p, "role").unwrap_or_else(|| SCOPE_MEMBER.into()));
            f.obj = group_obj_;
            if ctx.answered_is_grant {
                f.of_row = one_of(&row.refs, ROLE_ANSWERS);
            }
        }
        Some("decline") => {
            if ctx.answered_is_election_opening {
                f.kind = SeatKind::Decline;
                f.of_row = one_of(&row.refs, ROLE_ANSWERS);
                // No head, no target (N1).
                f.head.clear();
            } else {
                f.kind = SeatKind::Withdraw;
                f.target = one_of(&row.refs, ROLE_ANSWERS);
            }
        }
        Some("resignation") => {
            f.kind = SeatKind::Withdraw;
            f.resign_targets = ctx.resignation_targets.clone();
            f.target = f
                .resign_targets
                .first()
                .copied()
                .filter(|_| f.resign_targets.len() == 1);
        }
        // `proposal` is an invitation the crate reads none of; `keeps` is
        // `Other` with the group as its object.
        Some("keeps") => {
            f.obj = group_obj_;
        }
        _ => {}
    }
}

fn delegates(row: &PRow, ctx: &SeatCtx<'_>, p: &Value, f: &mut SeatFacts) {
    f.kind = SeatKind::Offer;
    f.to = vec![row.sub.clone()];
    let tokens = texts_of(member(p, "scope"));
    f.sub = tokens.iter().any(|t| t == SUB_DELEGATION);
    f.scope_tokens = tokens.into_iter().filter(|t| t != SUB_DELEGATION).collect();
    f.scope = f.scope_tokens.first().cloned();
    let room = text_of(p, "community_id").or_else(|| text_of(p, "family_id"));
    f.obj = room.and_then(|g| group_obj(row, ctx, &g));
    f.conf = if counted(row) {
        Some(Conf::Group)
    } else if f.under.is_some() || ctx.under_own_live_seat {
        Some(Conf::Seat)
    } else if f.obj.is_none() && row.refs.iter().all(|n| n.role != ROLE_UNDER) {
        // PROVISIONAL (asked Kernel 2026-11-29): conf on own-key rows.
        // PROVISIONAL (asked Kernel 2026-11-29): self-delegation over the signer's own key. The object
        // is that key. QUESTION FOR KERNEL: obj and conf of this arm.
        f.obj = Some(Obj::Key(row.signer.clone()));
        Some(Conf::Own)
    } else {
        None
    };
}

// ---------------------------------------------------------------------------
// Splits: one crate row per token / per act, sharing the row id.
// ---------------------------------------------------------------------------

/// One crate row per duty token of a `delegates_to` `scope[]` (G18). The rows
/// share the row id, so one withdrawal or unseat ends all of them. A row with
/// fewer than two tokens is returned as it is.
#[must_use]
pub fn split_scopes(row: &PRow) -> Vec<PRow> {
    if row.seat.scope_tokens.len() < 2 {
        return vec![row.clone()];
    }
    row.seat
        .scope_tokens
        .iter()
        .map(|t| {
            let mut r = row.clone();
            r.seat.scope = Some(t.clone());
            r
        })
        .collect()
}

/// One crate row per act under `refs.also.ack`, `of()` that act. A row naming
/// fewer than two acts is returned as it is.
#[must_use]
pub fn split_acks(row: &PRow) -> Vec<PRow> {
    let acts = ids_of(&row.refs, ROLE_ACK);
    if row.seat.kind != SeatKind::Ack || acts.len() < 2 {
        return vec![row.clone()];
    }
    acts.into_iter()
        .map(|a| {
            let mut r = row.clone();
            r.seat.of_row = Some(a);
            // N10: the count is read at this act's own head.
            if row.seat.conf == Some(Conf::Group) && ids_of(&row.refs, ROLE_HEAD).is_empty() {
                r.seat.head = row
                    .seat
                    .ack_heads
                    .iter()
                    .find(|(act, _)| *act == a)
                    .map(|(_, h)| h.clone())
                    .unwrap_or_default();
            }
            r
        })
        .collect()
}

/// One crate row per stay a resignation ends (G9): each carries one target,
/// all under the resignation's row id. A row with fewer than two targets is
/// returned as it is.
#[must_use]
pub fn split_resignations(row: &PRow) -> Vec<PRow> {
    if row.seat.kind != SeatKind::Withdraw || row.seat.resign_targets.len() < 2 {
        return vec![row.clone()];
    }
    row.seat
        .resign_targets
        .iter()
        .map(|t| {
            let mut r = row.clone();
            r.seat.target = Some(*t);
            r
        })
        .collect()
}

// ---------------------------------------------------------------------------
// The trait
// ---------------------------------------------------------------------------

impl super::k5::seat::SeatRow for PRow {
    type Word = Word;
    fn seat_kind(&self) -> SeatKind {
        self.seat.kind
    }
    fn word(s: &'static str) -> Word {
        s.into()
    }
    fn to(&self) -> &[Key] {
        &self.seat.to
    }
    fn scope(&self) -> Option<&Word> {
        self.seat.scope.as_ref()
    }
    fn obj(&self) -> Option<Obj<Id, Key>> {
        self.seat.obj.clone()
    }
    fn conf(&self) -> Option<Conf> {
        self.seat.conf
    }
    fn under(&self) -> Option<&Id> {
        self.seat.under.as_ref()
    }
    fn cosigners(&self) -> &[Key] {
        &self.seat.cosigners
    }
    fn subjects(&self) -> &[Key] {
        &self.seat.subjects
    }
    fn sub(&self) -> bool {
        self.seat.sub
    }
    fn head(&self) -> &[Id] {
        &self.seat.head
    }
    fn consensus_protocol(&self) -> Option<&Word> {
        self.seat.consensus_protocol.as_ref()
    }
    fn cohort_subkind(&self) -> Option<&Word> {
        self.seat.cohort_subkind.as_ref()
    }
    fn group_kind(&self) -> Option<&Word> {
        self.seat.group_kind.as_ref()
    }
    fn official(&self) -> Option<&Key> {
        self.seat.official.as_ref()
    }
    fn overseen_by(&self) -> Option<&Id> {
        self.seat.overseen_by.as_ref()
    }
    fn family_param(&self) -> Option<&Word> {
        self.seat.family_param.as_ref()
    }
    fn outcome(&self) -> Option<&Word> {
        self.seat.outcome.as_ref()
    }
    fn agent_registration(&self) -> bool {
        self.seat.agent_registration
    }
    fn target_key(&self) -> Option<&Key> {
        self.seat.target_key.as_ref()
    }
    fn protocol_entrenched(&self) -> Option<bool> {
        self.seat.protocol_entrenched
    }
    fn admission_quorum_basis(&self) -> Option<&Word> {
        self.seat.admission_quorum_basis.as_ref()
    }
    fn dissolves(&self) -> bool {
        self.seat.dissolves
    }
    fn bundle(&self) -> Option<&Id> {
        self.seat.bundle.as_ref()
    }
    fn role(&self) -> Option<&Word> {
        self.seat.role.as_ref()
    }
    fn regime(&self) -> Option<&Word> {
        self.seat.regime.as_ref()
    }
    fn lifts(&self) -> bool {
        self.seat.lifts
    }
    fn policy(&self) -> Option<&Word> {
        self.seat.policy.as_ref()
    }
    fn counted(&self) -> Option<&Word> {
        self.seat.counted.as_ref()
    }
    fn over(&self) -> Option<Obj<Id, Key>> {
        self.seat.over.clone()
    }
    fn need(&self) -> Option<usize> {
        self.seat.need
    }
    fn of(&self) -> Option<&Id> {
        self.seat.of_row.as_ref()
    }
    fn target(&self) -> Option<&Id> {
        self.seat.target.as_ref()
    }
    fn cites(&self) -> &[Id] {
        &self.seat.cites
    }
    fn duties(&self) -> &[Word] {
        &self.seat.duties
    }
    fn duty_holders(&self) -> &[(Word, Vec<Key>)] {
        &self.seat.duty_holders
    }
    fn merge(&self) -> bool {
        self.seat.merge
    }
    fn merge_members(&self) -> &[Key] {
        &self.seat.merge_members
    }
    fn weights(&self) -> &[(Key, u64)] {
        &self.seat.weights
    }
    fn ranking(&self) -> &[Key] {
        &self.seat.ranking
    }
    fn signing_key(&self) -> Option<&Key> {
        self.seat.signing_key.as_ref()
    }
    fn room(&self) -> Option<Obj<Id, Key>> {
        self.seat.room.clone()
    }
    fn licence_classes(&self) -> Option<&[(Word, bool)]> {
        self.seat.licence_classes.as_deref()
    }
    fn declared_cohort(&self) -> Option<&Word> {
        self.seat.declared_cohort.as_ref()
    }
    fn private_room(&self) -> bool {
        self.seat.private_room
    }
    fn rotates(&self) -> Option<(&Key, &Key)> {
        self.seat.rotates.as_ref().map(|(a, b)| (a, b))
    }
}
