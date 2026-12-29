//! Lane SEAT: `SeatRow` for `PRow` (WIRE_MAP.md 6.1, 7.2). Rows are built by
//! hand (raw fields + payload), `derive`d, and read through the trait.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ciris_persist::federation::edition2::names::{Name, RowId};
use ciris_persist::present::k5::cut::CutSpec;
use ciris_persist::present::k5::layers::kept;
use ciris_persist::present::k5::seat::{conclude, person_keys, SeatCut, SeatLaw, Seats};
use ciris_persist::present::k5::seat::{Conf, ElectionId, Obj, SeatKind, SeatRow};
use ciris_persist::present::seat::{
    derive, group_id_bytes, KeyRecordRole, PersistCut, SeatCtx, SeatPresentError, TargetSeat,
};
use ciris_persist::present::tables::seat_law;

use ciris_persist::present::{PRow, PVoice};
use ciris_verify_core::cde::Value;
use ciris_verify_core::namespace_match::family_id;
use std::collections::BTreeSet;

/// A well-formed group id: `group-` and the base64url of 32 zero bytes.
const GX: &str = "group-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn key(n: u8) -> String {
    let c = (b'a' + n) as char;
    format!(
        "urn:ietf:params:oauth:ckt:sha-256:{}",
        c.to_string().repeat(43)
    )
}
fn rid(n: u8) -> RowId {
    RowId([n; 32])
}
fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}
fn m(v: Vec<(&str, Value)>) -> Value {
    Value::Map(v.into_iter().map(|(k, v)| (t(k), v)).collect())
}
fn texts(v: &[&str]) -> Value {
    Value::Array(v.iter().map(|s| t(s)).collect())
}
fn member(k: u8, role: Option<&str>) -> Value {
    let mut e = vec![("key", t(&key(k))), ("joined_at", Value::Uint(1))];
    if let Some(r) = role {
        e.push(("role", t(r)));
    }
    m(e)
}

/// Build a row. `voices` are key numbers, the first the presenting signer.
#[allow(clippy::too_many_arguments)]
fn row(
    row_type: &str,
    prefix: &str,
    sub: &str,
    author: Option<&str>,
    payload: Value,
    refs: &[(&str, u8)],
    voices: &[u8],
) -> PRow {
    let refs: Vec<Name> = refs
        .iter()
        .map(|(r, n)| Name {
            role: (*r).to_owned(),
            row: rid(*n),
        })
        .collect();
    PRow {
        id: rid(200),
        signer: key(voices[0]),
        names: refs.iter().map(|n| n.row).collect(),
        refs,
        row_type: row_type.to_owned(),
        family: family_id(prefix),
        sub: sub.to_owned(),
        author: author.map(str::to_owned),
        asserted_at_ms: 1_000,
        payload: Some(payload),
        voices: voices
            .iter()
            .enumerate()
            .map(|(i, k)| PVoice {
                statement_id: [i as u8; 32],
                key: key(*k),
                iss: key(*k),
                iat: None,
                first_held_us: None,
            })
            .collect(),
        seat: Default::default(),
        win: Default::default(),
        key: Default::default(),
        content: Default::default(),
        aud: Default::default(),
        standing: Default::default(),
        mls: Default::default(),
        grant: None,
    }
}

fn derived(mut r: PRow, ctx: &SeatCtx<'_>) -> PRow {
    derive(&mut r, ctx).expect("presentable");
    r
}
/// A `key:record` presented as a registered key (the role is required).
fn d_reg(r: PRow) -> PRow {
    derived(
        r,
        &SeatCtx {
            key_record_role: Some(KeyRecordRole::Registered),
            ..Default::default()
        },
    )
}
fn d(r: PRow) -> PRow {
    derived(r, &SeatCtx::default())
}
fn s(x: &str) -> String {
    x.to_owned()
}

fn roster_first(extra: Vec<(&str, Value)>, voices: &[u8]) -> PRow {
    let mut p = vec![
        ("group_kind", t("community")),
        ("group", t(GX)),
        ("version", Value::Uint(1)),
        (
            "members",
            Value::Array(vec![member(0, None), member(1, None)]),
        ),
        ("consensus_protocol", t("majority")),
        ("nonce", Value::Bytes(vec![7; 32])),
    ];
    p.retain(|(k, _)| !extra.iter().any(|(e, _)| e == k));
    p.extend(extra);
    row("scores", "group:roster", GX, None, m(p), &[], voices)
}

#[test]
fn roster_first_version_is_a_founding_offer() {
    let r = d(roster_first(vec![], &[0, 1]));
    assert_eq!(r.seat_kind(), SeatKind::Offer);
    assert_eq!(r.conf(), Some(Conf::Own));
    assert_eq!(r.obj(), Some(Obj::Row(rid(200))));
    assert_eq!(r.scope(), Some(&s("member")));
    assert_eq!(r.to(), &[key(0), key(1)]);
    assert_eq!(r.consensus_protocol(), Some(&s("majority")));
    assert_eq!(r.group_kind(), Some(&s("community")));
    assert_eq!(r.cosigners(), &[key(1)]);
    assert!(r.head().is_empty());
    assert!(!r.merge());
}

#[test]
fn roster_infrastructure_founding_seats_founders() {
    let r = d(roster_first(
        vec![
            ("cohort_subkind", t("infrastructure")),
            (
                "cohort_subkind_payload",
                m(vec![(
                    "infrastructure_constraint",
                    m(vec![("admission_quorum_basis", t("founders"))]),
                )]),
            ),
            ("consensus_protocol_entrenched", Value::Bool(true)),
        ],
        &[0],
    ));
    assert_eq!(r.scope(), Some(&s("founder")));
    assert_eq!(r.cohort_subkind(), Some(&s("infrastructure")));
    assert_eq!(r.admission_quorum_basis(), Some(&s("founders")));
    assert_eq!(r.protocol_entrenched(), Some(true));
}

#[test]
fn roster_founding_duties_and_holders() {
    let r = d(roster_first(
        vec![
            ("policy", m(vec![("duties", texts(&["slash", "takedown"]))])),
            (
                "duty_holders",
                m(vec![("slash", Value::Array(vec![t(&key(0))]))]),
            ),
            ("membership", t("private")),
            ("declared_cohort", t("affiliations")),
        ],
        &[0, 1],
    ));
    assert_eq!(r.duties(), &[s("slash"), s("takedown")]);
    assert_eq!(r.duty_holders(), &[(s("slash"), vec![key(0)])]);
    assert!(r.private_room());
    assert_eq!(r.declared_cohort(), Some(&s("affiliations")));
}

#[test]
fn roster_record_members_top_level_only() {
    let r = d(roster_first(
        vec![
            ("designated_officials", m(vec![("privacy", t(&key(1)))])),
            ("weights", m(vec![(&key(0), Value::Uint(3))])),
            ("need", Value::Uint(4)),
        ],
        &[0],
    ));
    assert_eq!(r.official(), Some(&key(1)));
    // Not in the Constitution's CDDL: not presented.
    assert!(r.weights().is_empty());
    assert_eq!(r.need(), None);
    assert!(r.licence_classes().is_none());
}

#[test]
fn official_with_several_roles_is_none() {
    let r = d(roster_first(
        vec![(
            "designated_officials",
            m(vec![("a", t(&key(1))), ("b", t(&key(2)))]),
        )],
        &[0],
    ));
    assert_eq!(r.official(), None);
}

#[test]
fn record_members_inside_policy_are_not_read() {
    let r = d(roster_first(
        vec![(
            "policy",
            m(vec![
                ("cohort_subkind", t("infrastructure")),
                ("consensus_protocol_entrenched", Value::Bool(true)),
            ]),
        )],
        &[0],
    ));
    assert_eq!(r.cohort_subkind(), None);
    assert_eq!(r.protocol_entrenched(), None);
    assert_eq!(r.scope(), Some(&s("member")));
}

#[test]
fn roster_later_version_is_a_counted_record_change() {
    let f = |g: &RowId| (*g == RowId([0; 32])).then(|| rid(1));
    let ctx = SeatCtx {
        resolve_group: Some(&f),
        ..Default::default()
    };
    let p = m(vec![
        ("group_kind", t("community")),
        ("group", t(GX)),
        ("version", Value::Uint(2)),
        ("members", Value::Array(vec![member(0, None)])),
        ("consensus_protocol", t("unanimous")),
        ("dissolved_at", Value::Uint(5)),
    ]);
    let r = derived(
        row(
            "scores",
            "group:roster",
            GX,
            None,
            p,
            &[("head", 1)],
            &[0, 1],
        ),
        &ctx,
    );
    assert_eq!(r.seat_kind(), SeatKind::Offer);
    assert_eq!(r.conf(), Some(Conf::Group));
    assert_eq!(r.scope(), Some(&s("record")));
    assert_eq!(r.obj(), Some(Obj::Row(rid(1))));
    assert_eq!(r.head(), &[rid(1)]);
    assert!(r.dissolves());
    assert!(!r.merge());
    assert_eq!(r.signing_key(), None);
}

#[test]
fn roster_merge_names_two_heads() {
    let p = m(vec![
        ("group_kind", t("family")),
        ("group", t(GX)),
        ("version", Value::Uint(3)),
        (
            "members",
            Value::Array(vec![member(0, Some("founder")), member(1, None)]),
        ),
        ("consensus_protocol", t("majority")),
    ]);
    let r = d(row(
        "scores",
        "group:roster",
        GX,
        None,
        p,
        &[("head", 1), ("further_heads", 2)],
        &[0],
    ));
    assert!(r.merge());
    assert_eq!(r.scope(), Some(&s("member")));
    assert_eq!(r.conf(), Some(Conf::Group));
    assert_eq!(r.merge_members(), &[key(0), key(1)]);
    assert_eq!(r.head(), &[rid(1), rid(2)]);
    assert_eq!(r.role(), None);
}

fn membership(
    leaf: &str,
    extra: Vec<(&str, Value)>,
    refs: &[(&str, u8)],
    author: Option<&str>,
    voices: &[u8],
) -> PRow {
    let mut p = vec![
        ("dimension", t(&format!("membership:{leaf}:v1"))),
        ("group", t(GX)),
        ("member", t(&key(5))),
    ];
    p.extend(extra);
    row(
        "scores",
        "membership:{stage}",
        &key(5),
        author,
        m(p),
        refs,
        voices,
    )
}

#[test]
fn widening_is_a_counted_offer_of_the_member() {
    let f = |_: &RowId| Some(rid(1));
    let ctx = SeatCtx {
        resolve_group: Some(&f),
        ..Default::default()
    };
    let r = derived(
        membership(
            "widening",
            vec![("role", t("steward"))],
            &[("head", 1), ("also:stands_on", 8)],
            None,
            &[0, 1, 2],
        ),
        &ctx,
    );
    assert_eq!(r.seat_kind(), SeatKind::Offer);
    assert_eq!(r.conf(), Some(Conf::Group));
    assert_eq!(r.to(), &[key(5)]);
    assert_eq!(r.scope(), Some(&s("member")));
    assert_eq!(r.obj(), Some(Obj::Row(rid(1))));
    assert_eq!(r.role(), Some(&s("steward")));
    assert_eq!(r.bundle(), Some(&rid(8)));
    assert_eq!(r.head(), &[rid(1)]);
    assert_eq!(r.cosigners(), &[key(1), key(2)]);
    // Section 32: a counted widening with no landing is `cosigned_act`.
    assert_eq!(r.policy(), Some(&s("cosigned_act")));
}

#[test]
fn the_policy_word_of_a_counted_widening_follows_its_shape() {
    let f = |_: &RowId| Some(rid(1));
    let ctx = |policy: Option<&str>| SeatCtx {
        resolve_group: Some(&f),
        policy: policy.map(s),
        ..Default::default()
    };
    let word = |author: Option<&str>, voices: &[u8], leaf: &str, c: &SeatCtx<'_>| {
        derived(membership(leaf, vec![], &[("head", 1)], author, voices), c)
            .policy()
            .cloned()
    };
    // A counted removal: the same.
    assert_eq!(
        word(None, &[0, 1], "removal", &ctx(None)),
        Some(s("cosigned_act"))
    );
    // The caller's word wins.
    assert_eq!(
        word(None, &[0, 1], "widening", &ctx(Some("community_invite"))),
        Some(s("community_invite"))
    );
    // One statement (a lone act) and an authored row take none.
    assert_eq!(word(None, &[0], "removal", &ctx(None)), None);
    assert_eq!(word(Some(&key(0)), &[0, 1], "widening", &ctx(None)), None);
}

#[test]
fn widening_of_an_agent_key_is_scope_agent() {
    let ctx = SeatCtx {
        subject_is_agent: true,
        ..Default::default()
    };
    let r = derived(
        membership("widening", vec![], &[("head", 1)], None, &[0]),
        &ctx,
    );
    assert_eq!(r.scope(), Some(&s("agent")));
}

#[test]
fn removal_is_a_counted_unseat() {
    let r = d(membership(
        "removal",
        vec![("lifts", Value::Bool(true))],
        &[("head", 1)],
        None,
        &[0, 3],
    ));
    assert_eq!(r.seat_kind(), SeatKind::Unseat);
    assert_eq!(r.conf(), Some(Conf::Group));
    assert_eq!(r.to(), &[key(5)]);
    assert_eq!(r.scope(), Some(&s("member")));
    assert!(r.lifts());
    assert_eq!(r.cosigners(), &[key(3)]);
}

#[test]
fn acceptance_of_a_proposal_is_standing() {
    let r = d(membership(
        "acceptance",
        vec![],
        &[("answers", 4)],
        Some(&key(5)),
        &[5],
    ));
    assert_eq!(r.seat_kind(), SeatKind::Accept);
    assert_eq!(r.of(), None);
    assert_eq!(r.scope(), Some(&s("member")));
    assert_eq!(r.signing_key(), Some(&key(5)));
}

#[test]
fn acceptance_of_a_grant_names_it() {
    let ctx = SeatCtx {
        answered_is_grant: true,
        ..Default::default()
    };
    let r = derived(
        membership(
            "acceptance",
            vec![("role", t("duty"))],
            &[("answers", 4)],
            Some(&key(5)),
            &[5],
        ),
        &ctx,
    );
    assert_eq!(r.of(), Some(&rid(4)));
    assert_eq!(r.scope(), Some(&s("duty")));
}

#[test]
fn decline_answers_its_proposal() {
    // Kernel 0.6: a membership decline is a Decline naming the proposal it
    // answers (`answers()`), never a withdrawal of it.
    let r = d(membership(
        "decline",
        vec![],
        &[("answers", 4)],
        Some(&key(5)),
        &[5],
    ));
    assert_eq!(r.seat_kind(), SeatKind::Decline);
    assert_eq!(r.answers(), Some(&rid(4)));
    assert_eq!(r.target(), None);
}

#[test]
fn resignation_is_a_withdrawal_with_the_bridge_targets() {
    let ctx = SeatCtx {
        resignation_target: Some(rid(6)),
        ..Default::default()
    };
    let r = derived(
        membership("resignation", vec![], &[("head", 1)], Some(&key(5)), &[5]),
        &ctx,
    );
    // Kernel 0.6: a resignation names no target; the crate derives what it ends.
    assert_eq!(r.seat_kind(), SeatKind::Withdraw);
    assert!(r.resigns());
    assert_eq!(r.target(), None);
    assert_eq!(r.head(), &[rid(1)]);
    let r = d(membership(
        "resignation",
        vec![],
        &[("head", 1)],
        Some(&key(5)),
        &[5],
    ));
    assert_eq!(r.target(), None);
}

#[test]
fn a_resignation_over_several_tips_is_one_row() {
    // Section 31 item 4: ONE Withdraw; every named head stays in `head()` and
    // `names()`.
    let ctx = SeatCtx {
        resignation_target: Some(rid(6)),
        ..Default::default()
    };
    let r = derived(
        membership(
            "resignation",
            vec![],
            &[("head", 1), ("head", 2)],
            Some(&key(5)),
            &[5],
        ),
        &ctx,
    );
    assert_eq!(r.seat_kind(), SeatKind::Withdraw);
    assert!(r.resigns());
    assert_eq!(r.target(), None);
    assert_eq!(r.head(), &[rid(1), rid(2)]);
    assert!(r.names.contains(&rid(1)) && r.names.contains(&rid(2)));
}

#[test]
fn a_proposal_is_a_proposal_and_keeps_is_other() {
    // Kernel 0.6: a membership proposal is `SeatKind::Proposal`.
    let r = d(membership(
        "proposal",
        vec![],
        &[("head", 1)],
        Some(&key(0)),
        &[0],
    ));
    assert_eq!(r.seat_kind(), SeatKind::Proposal);
    let r = d(membership(
        "keeps",
        vec![],
        &[("head", 1), ("also:cites", 3)],
        None,
        &[0, 1],
    ));
    assert_eq!(r.seat_kind(), SeatKind::Other);
    assert_eq!(r.cites(), &[rid(3)]);
}

fn delegates(
    author: Option<&str>,
    scopes: &[&str],
    refs: &[(&str, u8)],
    extra: Vec<(&str, Value)>,
    voices: &[u8],
) -> PRow {
    let mut p = vec![("scope", texts(scopes))];
    p.extend(extra);
    row(
        "delegates_to",
        "self:delegates_to",
        &key(7),
        author,
        m(p),
        refs,
        voices,
    )
}

#[test]
fn delegates_to_group_arm_is_counted() {
    let f = |_: &RowId| Some(rid(1));
    let ctx = SeatCtx {
        resolve_group: Some(&f),
        ..Default::default()
    };
    let r = derived(
        delegates(
            None,
            &["slash", "sub_delegation"],
            &[("head", 1)],
            vec![("community_id", t(GX))],
            &[0, 1],
        ),
        &ctx,
    );
    assert_eq!(r.seat_kind(), SeatKind::Offer);
    assert_eq!(r.conf(), Some(Conf::Group));
    assert_eq!(r.to(), &[key(7)]);
    assert!(r.sub());
    assert_eq!(r.obj(), Some(Obj::Row(rid(1))));
    assert_eq!(r.scope(), Some(&s("slash")));
}

#[test]
fn delegates_to_authored_under_a_seat_and_own() {
    let r = d(delegates(
        Some(&key(0)),
        &["slash"],
        &[("also:under", 9)],
        vec![],
        &[0, 7],
    ));
    // (An own-key delegation names no room: Own; the room arms are in
    // `delegates_to_over_a_room_follows_section_8`.)
    assert_eq!(r.conf(), Some(Conf::Own));
    assert!(!r.sub());
    assert_eq!(r.cosigners(), &[key(7)]);
    let own = row(
        "delegates_to",
        "self:delegates_to",
        &key(0),
        Some(&key(0)),
        m(vec![("scope", texts(&["key"]))]),
        &[],
        &[0],
    );
    assert_eq!(d(own).conf(), Some(Conf::Own));
}

fn owner_binding(node: u8, owner: u8) -> PRow {
    row(
        "delegates_to",
        "ownership:{relation}:{target_kind}:{version}",
        &key(node),
        Some(&key(owner)),
        m(vec![("dimension", t("ownership:owns:node:v1"))]),
        &[],
        &[node, owner],
    )
}

/// An owner binding whose owner signs with a DEVICE key: the owner's statement
/// has `iss` = the owner identity and `key` = a different key.
fn owner_binding_by_device(node: u8, owner: u8, device: u8) -> PRow {
    let mut r = owner_binding(node, owner);
    r.voices[1].key = key(device);
    r
}

#[test]
fn owner_binding_is_the_kernels_shape() {
    // Kernel's own binding: signer the node, `to` [owner], owner a cosigner,
    // scope owner, object Key(node), Conf::Own.
    let r = d(owner_binding(7, 0));
    assert_eq!(r.seat_kind(), SeatKind::Offer);
    assert_eq!(r.signer, key(7));
    assert_eq!(r.to(), &[key(0)]);
    assert_eq!(r.cosigners(), &[key(0)]);
    assert_eq!(r.to(), r.cosigners());
    assert_eq!(r.scope(), Some(&s("owner")));
    assert_eq!(r.obj(), Some(Obj::Key(key(7))));
    assert_eq!(r.conf(), Some(Conf::Own));
}

/// A cut over keys only: every row is on its signer's key slot, none cuts.
struct KeyCut;
impl CutSpec<PRow> for KeyCut {
    type Slot = String;
    type Say = String;
    fn key_slot(&self, k: &String) -> String {
        k.clone()
    }
    fn on_slots(&self, r: &PRow) -> BTreeSet<String> {
        std::iter::once(r.signer.clone()).collect()
    }
    fn cuts_of(&self, _: &PRow) -> BTreeSet<String> {
        BTreeSet::new()
    }
    fn says(&self, _: &PRow) -> String {
        String::new()
    }
}

#[test]
fn owner_binding_through_seats_owner_returns_the_owner() {
    // Kernel 0.6: the binding concludes on its two statements; the owner
    // reading names an owner only over a set holding the owner's user
    // registration and key record, which this binding-only set lacks. The
    // positive case, with the person's record held, is the real-store claim
    // witness (`produce_drafts::a_node_is_claimed_and_the_owner_binding_seats`).
    let law = SeatLaw::default();
    let alone = vec![d(owner_binding(7, 0))];
    let c = conclude(kept(&alone, |_| true), &law, &KeyCut, &|_| true, None);
    assert!(c.concluded(0));
    assert_eq!(Seats::new(&c, &law, &KeyCut, None).owner(&key(7)), None);
}

#[test]
fn owner_binding_to_is_the_key_of_the_owners_statement_not_author_or_sub() {
    // The owner (identity key(0)) signs with device key(5).
    let r = d(owner_binding_by_device(7, 0, 5));
    assert_eq!(r.to(), &[key(5)]);
    assert_eq!(r.cosigners(), &[key(5)]);
    assert_ne!(r.to(), &[key(0)], "not the author");
    assert_ne!(r.to(), &[key(7)], "not the sub");
    assert_eq!(r.signer, key(7));
    assert_eq!(r.scope(), Some(&s("owner")));
    assert_eq!(r.obj(), Some(Obj::Key(key(7))));
    assert_eq!(r.conf(), Some(Conf::Own));
}

#[test]
fn owner_binding_by_a_device_concludes_without_naming_an_owner_alone() {
    // As above: the binding by the owner's device key concludes; no owner is
    // named without the owner's registration in the set.
    let rows = vec![d(owner_binding_by_device(7, 0, 5))];
    let law = SeatLaw::default();
    let c = conclude(kept(&rows, |_| true), &law, &KeyCut, &|_| true, None);
    assert!(c.concluded(0));
    assert_eq!(Seats::new(&c, &law, &KeyCut, None).owner(&key(7)), None);
}

#[test]
fn owner_binding_without_exactly_one_owner_statement_is_not_presentable() {
    let mut none = owner_binding(7, 0);
    none.voices.truncate(1);
    let mut r = none;
    assert!(derive(&mut r, &SeatCtx::default()).is_err());
    let mut two = owner_binding(7, 0);
    let mut extra = two.voices[1].clone();
    extra.statement_id = [9; 32];
    extra.key = key(5);
    two.voices.push(extra);
    assert!(derive(&mut two, &SeatCtx::default()).is_err());
}

#[test]
fn key_record_registers_and_flags_agents() {
    let p = |ty: &[&str]| m(vec![("identity_type", texts(ty))]);
    let r = d_reg(row(
        "scores",
        "key:record",
        &key(3),
        Some(&key(3)),
        p(&["agent"]),
        &[],
        &[3],
    ));
    assert_eq!(r.seat_kind(), SeatKind::Offer);
    assert_eq!(r.scope(), Some(&s("registered")));
    assert_eq!(r.obj(), Some(Obj::Key(key(3))));
    assert_eq!(r.conf(), Some(Conf::Own));
    assert!(r.agent_registration());
    let r = d_reg(row(
        "scores",
        "key:record",
        &key(3),
        Some(&key(3)),
        p(&["user"]),
        &[],
        &[3],
    ));
    assert!(!r.agent_registration());
}

#[test]
fn key_revocation_by_the_key_itself_unseats_registered() {
    let r = d(row(
        "scores",
        "key:revocation",
        &key(3),
        Some(&key(3)),
        m(vec![]),
        &[],
        &[3],
    ));
    assert_eq!(r.seat_kind(), SeatKind::Unseat);
    assert_eq!(r.scope(), Some(&s("registered")));
    assert_eq!(r.to(), &[key(3)]);
    assert_eq!(r.conf(), Some(Conf::Own));
    let by_person = d(row(
        "scores",
        "key:revocation",
        &key(3),
        Some(&key(3)),
        m(vec![]),
        &[],
        &[4],
    ));
    assert_eq!(by_person.seat_kind(), SeatKind::Other);
    let other = d(row(
        "scores",
        "key:revocation",
        &key(3),
        Some(&key(4)),
        m(vec![]),
        &[],
        &[4],
    ));
    assert_eq!(other.seat_kind(), SeatKind::Other);
}

fn occ_payload() -> Value {
    m(vec![
        ("identity_key_id", t(&key(1))),
        ("occurrence_key_id", t(&key(2))),
    ])
}

fn founding_ctx() -> SeatCtx<'static> {
    SeatCtx {
        self_roster_founding: Some(rid(99)),
        ..Default::default()
    }
}

#[test]
fn occurrence_and_its_revocation_are_group_rows_of_the_self_roster() {
    let ctx = SeatCtx {
        policy: Some(s("self_roster_add")),
        counted: Some(s("self")),
        ..founding_ctx()
    };
    // The new key (2) signs too: it is a voice of the row, so a cosigner.
    let r = derived(
        row(
            "scores",
            "identity:occurrence",
            &key(1),
            None,
            occ_payload(),
            &[("head", 3)],
            &[1, 2],
        ),
        &ctx,
    );
    assert_eq!(r.seat_kind(), SeatKind::Offer);
    assert_eq!(r.scope(), Some(&s("self")));
    assert_eq!(r.to(), &[key(2)]);
    assert_eq!(r.obj(), Some(Obj::Row(rid(99))));
    assert_eq!(r.conf(), Some(Conf::Group));
    assert!(r.cosigners().contains(&key(2)));
    assert_eq!(r.head(), &[rid(3)]);
    assert_eq!(r.policy(), Some(&s("self_roster_add")));
    assert_eq!(r.counted(), Some(&s("self")));
    // Even an authored occurrence is a Group row, never Own.
    let authored = derived(
        row(
            "scores",
            "identity:occurrence",
            &key(1),
            Some(&key(1)),
            occ_payload(),
            &[],
            &[1, 2],
        ),
        &ctx,
    );
    assert_eq!(authored.conf(), Some(Conf::Group));
    let rev = derived(
        row(
            "scores",
            "identity:occurrence_revocation",
            &key(1),
            None,
            occ_payload(),
            &[("head", 3)],
            &[1, 4],
        ),
        &founding_ctx(),
    );
    assert_eq!(rev.seat_kind(), SeatKind::Unseat);
    assert_eq!(rev.scope(), Some(&s("self")));
    assert_eq!(rev.to(), &[key(2)]);
    assert_eq!(rev.obj(), Some(Obj::Row(rid(99))));
    assert_eq!(rev.conf(), Some(Conf::Group));
}

#[test]
fn a_self_roster_row_without_its_founding_row_is_not_presentable() {
    let mut r = row(
        "scores",
        "identity:occurrence",
        &key(1),
        None,
        occ_payload(),
        &[],
        &[1, 2],
    );
    assert_eq!(
        derive(&mut r, &SeatCtx::default()),
        Err(SeatPresentError::NoSelfRosterFounding)
    );
    let mut bad = row(
        "scores",
        "identity:occurrence",
        &key(1),
        None,
        m(vec![]),
        &[],
        &[1, 2],
    );
    assert_eq!(
        derive(&mut bad, &founding_ctx()),
        Err(SeatPresentError::NoOccurrenceKey)
    );
}

/// One row for both ways a device list changes: the counted change is a seat
/// row, and the same row says the key its one-day window adds or removes.
#[test]
fn a_list_change_is_a_seat_row_that_says_the_key_it_adds_or_removes() {
    let make = |family: &str, voices: &[u8]| {
        d_with(
            row("scores", family, &key(1), None, occ_payload(), &[], voices),
            &founding_ctx(),
        )
    };
    let ev = make("identity:occurrence_revocation", &[1]);
    assert_eq!(ev.seat_kind(), SeatKind::Unseat);
    assert_eq!(ev.evicts(), Some(&key(2)));
    assert_eq!(ev.adds(), None);
    assert_eq!(ev.obj(), Some(Obj::Row(rid(99))));
    let ad = make("identity:occurrence", &[1, 2]);
    assert_eq!(ad.seat_kind(), SeatKind::Offer);
    assert_eq!(ad.adds(), Some(&[key(2)][..]));
    assert_eq!(ad.evicts(), None);
    assert!(ad.cosigners().contains(&key(2)));
}

fn d_with(r: PRow, ctx: &SeatCtx<'_>) -> PRow {
    derived(r, ctx)
}

#[test]
fn a_landing_names_its_opener_and_the_outcome() {
    for (leaf, word) in [("landed", "landed"), ("refused", "refused")] {
        let r = d(row(
            "scores",
            "window:{state}",
            &key(1),
            None,
            m(vec![("dimension", t(&format!("window:{leaf}:v1")))]),
            &[("target", 8), ("prev", 6)],
            &[1],
        ));
        assert_eq!(r.landing(), Some((&rid(8), &s(word))), "{leaf}");
        assert_eq!(r.seat_kind(), SeatKind::Other);
    }
    // No `target`: no landing.
    let none = d(row(
        "scores",
        "window:{state}",
        &key(1),
        None,
        m(vec![("dimension", t("window:landed:v1"))]),
        &[],
        &[1],
    ));
    assert_eq!(none.landing(), None);
}

#[test]
fn a_group_id_is_the_32_bytes_its_text_decodes_to() {
    let bytes = [0xA5u8; 32];
    let text = format!("group-{}", URL_SAFE_NO_PAD.encode(bytes));
    assert_eq!(group_id_bytes(&text), Some(RowId(bytes)));
    // Wrong prefix, wrong length, not base64url.
    assert_eq!(group_id_bytes(&text["group-".len()..]), None);
    assert_eq!(
        group_id_bytes(&format!("group-{}", URL_SAFE_NO_PAD.encode([1u8; 31]))),
        None
    );
    assert_eq!(
        group_id_bytes(&format!("group-{}", URL_SAFE_NO_PAD.encode([1u8; 33]))),
        None
    );
    assert_eq!(group_id_bytes("group-X"), None);
    // A founding record presents it through `SeatRow::group_id`.
    let r = d(roster_first(vec![("group", t(&text))], &[0, 1]));
    assert_eq!(r.group_id(), Some(&RowId(bytes)));
    // A later version does not found; it declares none.
    let later = d(row(
        "scores",
        "group:roster",
        &text,
        None,
        m(vec![
            ("group_kind", t("community")),
            ("group", t(&text)),
            ("members", Value::Array(vec![member(0, None)])),
        ]),
        &[("head", 1)],
        &[0, 1],
    ));
    assert_eq!(later.group_id(), None);
}

#[test]
fn single_withdraws_is_a_withdraw_with_a_target() {
    let ctx = SeatCtx {
        withdraw_scope: Some(s("slash")),
        ..Default::default()
    };
    let r = derived(
        row(
            "withdraws",
            "membership:{stage}",
            &key(5),
            Some(&key(5)),
            m(vec![]),
            &[("target", 4)],
            &[5],
        ),
        &ctx,
    );
    assert_eq!(r.seat_kind(), SeatKind::Withdraw);
    assert_eq!(r.target(), Some(&rid(4)));
    assert_eq!(r.scope(), Some(&s("slash")));
}

/// A `withdraws` counts for a target of the family it states; under another
/// it is a row of no seat act, authored or counted.
#[test]
fn a_withdraws_of_another_family_than_its_targets_is_no_seat_act() {
    for author in [Some(key(5)), None] {
        for (target, kind) in [
            ("self:delegates_to", SeatKind::Other),
            (
                "membership:{stage}",
                if author.is_some() {
                    SeatKind::Withdraw
                } else {
                    SeatKind::Unseat
                },
            ),
        ] {
            let ctx = SeatCtx {
                target_family: Some(family_id(target)),
                ..Default::default()
            };
            let r = derived(
                row(
                    "withdraws",
                    "membership:{stage}",
                    &key(5),
                    author.as_deref(),
                    m(vec![]),
                    &[("target", 4)],
                    &[5],
                ),
                &ctx,
            );
            assert_eq!(r.seat_kind(), kind, "{author:?} {target}");
            let named = (kind != SeatKind::Other).then(|| rid(4));
            assert_eq!(r.target(), named.as_ref(), "{author:?} {target}");
        }
    }
}

#[test]
fn counted_withdraws_unseats_with_the_targets_cells() {
    let ctx = SeatCtx {
        target_seat: Some(TargetSeat {
            to: vec![key(5)],
            scope: Some(s("member")),
            obj: Some(Obj::Row(rid(1))),
        }),
        ..Default::default()
    };
    let r = derived(
        row(
            "withdraws",
            "membership:{stage}",
            &key(5),
            None,
            m(vec![]),
            &[("target", 4), ("head", 1)],
            &[0, 1],
        ),
        &ctx,
    );
    assert_eq!(r.seat_kind(), SeatKind::Unseat);
    assert_eq!(r.conf(), Some(Conf::Group));
    assert_eq!(r.to(), &[key(5)]);
    assert_eq!(r.scope(), Some(&s("member")));
    assert_eq!(r.obj(), Some(Obj::Row(rid(1))));
    assert_eq!(r.target(), Some(&rid(4)));
    // Over a founding record, a room's or a key list's, it ends no seat.
    for family in ["group:roster", "key:record"] {
        let r = derived(
            row(
                "withdraws",
                family,
                &key(5),
                None,
                m(vec![]),
                &[("target", 4), ("head", 4)],
                &[0, 1],
            ),
            &ctx,
        );
        assert_eq!(r.seat_kind(), SeatKind::Other, "{family}");
        assert!(r.to().is_empty(), "{family}");
    }
}

#[test]
fn a_receipt_over_several_acts_and_several_scope_tokens_are_not_readable() {
    // Crate gaps (section 31 items 6 and 7, Kernel 0.5.3): never presented as
    // if all copies were read.
    let mut ack = row(
        "scores",
        "act:ack",
        &key(0),
        Some(&key(0)),
        m(vec![]),
        &[("also:ack", 3), ("also:ack", 4)],
        &[0],
    );
    let id = ack.id;
    assert!(matches!(
        derive(&mut ack, &SeatCtx::default()),
        Err(SeatPresentError::SplitNotReadable { row, .. }) if row == id
    ));
    let mut two = delegates(
        None,
        &["slash", "takedown"],
        &[("head", 1)],
        vec![],
        &[0, 1],
    );
    assert!(matches!(
        derive(&mut two, &SeatCtx::default()),
        Err(SeatPresentError::SplitNotReadable { .. })
    ));
}

#[test]
fn counted_ack_is_a_group_receipt_of_the_body() {
    let f = |_: &RowId| Some(rid(1));
    let ctx = SeatCtx {
        resolve_group: Some(&f),
        receipt_heads: vec![(rid(3), vec![rid(2)])],
        ..Default::default()
    };
    let r = derived(
        row(
            "scores",
            "act:ack",
            GX,
            None,
            m(vec![]),
            &[("also:ack", 3)],
            &[0, 1],
        ),
        &ctx,
    );
    assert_eq!(r.seat_kind(), SeatKind::Ack);
    assert_eq!(r.conf(), Some(Conf::Group));
    assert_eq!(r.obj(), Some(Obj::Row(rid(1))));
    assert_eq!(r.of(), Some(&rid(3)));
    assert_eq!(r.head(), &[rid(2)]);
}

#[test]
fn reader_ack_carries_the_room() {
    let ctx = SeatCtx {
        reader_ack_room: Some(Obj::Row(rid(1))),
        ..Default::default()
    };
    let r = derived(
        row(
            "scores",
            "chat:.kind",
            "x",
            Some(&key(0)),
            m(vec![]),
            &[("head", 1)],
            &[0],
        ),
        &ctx,
    );
    assert_eq!(r.seat_kind(), SeatKind::Ack);
    assert_eq!(r.room(), Some(Obj::Row(rid(1))));
}

/// v63.9.0 (Kernel 0.13; CC 4.5.13): the rows of a moderator election as the Kernel reads
/// them. Nothing opens one: each row states the election it is of, which the ask layer
/// finds from the rows it names.
#[test]
fn an_elections_rows() {
    let f = |_: &RowId| Some(rid(1));
    let election = ElectionId {
        room: Obj::Row(rid(1)),
        tips: vec![rid(4)],
    };
    let ctx = SeatCtx {
        resolve_group: Some(&f),
        election: Some(election.clone()),
        ..Default::default()
    };
    let of_room = |more: Vec<(&str, Value)>| {
        let mut v = vec![("community_id", t(GX))];
        v.extend(more);
        m(v)
    };
    // A ballot, best first; no head.
    let b = derived(
        row(
            "scores",
            "ballot:moderator",
            &key(0),
            Some(&key(0)),
            of_room(vec![("ranks", texts(&[&key(2), &key(3)]))]),
            &[("also:cites", 4)],
            &[0],
        ),
        &ctx,
    );
    assert_eq!(b.seat_kind(), SeatKind::Ballot);
    assert_eq!(b.ranking(), &[key(2), key(3)]);
    assert_eq!(b.election_id(), Some(election.clone()));
    assert_eq!(b.obj(), Some(Obj::Row(rid(1))));
    assert!(b.head().is_empty() && b.of().is_none());
    // A decline.
    let d = derived(
        row(
            "scores",
            "ballot:moderator_decline",
            &key(3),
            Some(&key(3)),
            of_room(vec![]),
            &[("also:cites", 4)],
            &[3],
        ),
        &ctx,
    );
    assert_eq!(d.seat_kind(), SeatKind::Decline);
    assert_eq!(d.election_id(), Some(election.clone()));
    assert!(d.answers().is_none() && d.of().is_none());
    // The winner's acceptance: the head, and exactly the rows it was counted over.
    let counted = SeatCtx {
        election_set: vec![rid(8), rid(7)],
        election: Some(election.clone()),
        resolve_group: Some(&f),
        ..Default::default()
    };
    let a = derived(
        row(
            "scores",
            "ballot:moderator_acceptance",
            &key(2),
            Some(&key(2)),
            of_room(vec![]),
            &[
                ("head", 1),
                ("also:ack", 8),
                ("also:ack", 7),
                ("also:cites", 4),
            ],
            &[2],
        ),
        &counted,
    );
    assert_eq!(a.seat_kind(), SeatKind::Offer);
    assert_eq!(a.scope(), Some(&s("moderate")));
    assert_eq!(a.conf(), Some(Conf::Group));
    assert_eq!(a.policy(), Some(&s("moderator_election")));
    assert_eq!(a.to(), &[key(2)]);
    assert_eq!(a.head(), &[rid(1)]);
    assert_eq!(a.set(), &[rid(8), rid(7)]);
    assert_eq!(a.election_id(), Some(election.clone()));
    // The two rows of a window: the held one names the candidate whose grace it is.
    let window = |leaf: &str, refs: &[(&str, u8)], cand: Option<String>| {
        let ctx = SeatCtx {
            window_cand: cand,
            election: Some(election.clone()),
            resolve_group: Some(&f),
            ..Default::default()
        };
        let dimension = format!("window:{leaf}:v1");
        derived(
            row(
                "scores",
                "window:{state}",
                &key(0),
                Some(&key(0)),
                of_room(vec![("dimension", t(&dimension))]),
                refs,
                &[0],
            ),
            &ctx,
        )
    };
    let held = window("held", &[("also:cites", 4)], Some(key(2)));
    assert_eq!(held.seat_kind(), SeatKind::WindowHeld);
    assert_eq!(held.window_cand(), Some(&key(2)));
    assert_eq!(held.election_id(), Some(election.clone()));
    let landed = window("landed", &[("prev", 9)], None);
    assert_eq!(landed.seat_kind(), SeatKind::WindowLanded);
    assert_eq!(landed.window_held(), Some(&rid(9)));
    // A ballot of no election the ask layer finds is read and counts nothing.
    let none = a_ballot_of_no_election(&f);
    assert_eq!(none.election_id(), None);
}

fn a_ballot_of_no_election(f: &dyn Fn(&RowId) -> Option<RowId>) -> PRow {
    let ctx = SeatCtx {
        resolve_group: Some(f),
        ..Default::default()
    };
    let p = m(vec![("community_id", t(GX)), ("ranks", texts(&[&key(2)]))]);
    let r = row(
        "scores",
        "ballot:moderator",
        &key(0),
        Some(&key(0)),
        p,
        &[],
        &[0],
    );
    derived(r, &ctx)
}

/// v63.9.0 (CC 3.1.3, CC 4.5.13): one holder's seat for one duty, ended by a count; and the
/// holder's own end of it, which states the duty. A founding record's `withdraws` that
/// states none ends nothing.
#[test]
fn the_two_ends_of_a_duty_seat() {
    let f = |_: &RowId| Some(rid(1));
    let ctx = SeatCtx {
        resolve_group: Some(&f),
        ..Default::default()
    };
    let end = derived(
        row(
            "scores",
            "duty_seat:end",
            &key(3),
            None,
            m(vec![
                ("community_id", t(GX)),
                ("holder", t(&key(3))),
                ("duty", t("moderate")),
            ]),
            &[("head", 1)],
            &[0, 2],
        ),
        &ctx,
    );
    assert_eq!(end.seat_kind(), SeatKind::Unseat);
    assert_eq!(end.conf(), Some(Conf::Group));
    assert_eq!(end.to(), &[key(3)]);
    assert_eq!(end.scope(), Some(&s("moderate")));
    assert_eq!(end.obj(), Some(Obj::Row(rid(1))));
    assert_eq!(end.target(), None);
    let own = |duty: Option<&str>| {
        let ctx = SeatCtx {
            target_family: Some(family_id("group:roster")),
            target_seat: Some(TargetSeat {
                to: vec![key(3)],
                scope: Some(s("member")),
                obj: Some(Obj::Row(rid(1))),
            }),
            ..Default::default()
        };
        let p = duty.map_or_else(|| m(vec![]), |d| m(vec![("duty", t(d))]));
        derived(
            row(
                "withdraws",
                "group:roster",
                GX,
                Some(&key(3)),
                p,
                &[("head", 1), ("target", 1)],
                &[3],
            ),
            &ctx,
        )
    };
    let laid = own(Some("moderate"));
    assert_eq!(laid.seat_kind(), SeatKind::Withdraw);
    assert_eq!(laid.scope(), Some(&s("moderate")));
    assert_eq!(laid.target(), Some(&rid(1)));
    assert_eq!(own(None).seat_kind(), SeatKind::Other);
}

#[test]
fn founders_amendment_names_every_founder() {
    let p = m(vec![
        ("group_kind", t("community")),
        ("cohort_subkind", t("infrastructure")),
        ("group", t(GX)),
        ("version", Value::Uint(2)),
        (
            "members",
            Value::Array(vec![
                member(0, Some("founder")),
                member(1, Some("founder")),
                member(2, None),
            ]),
        ),
        ("consensus_protocol", t("majority")),
    ]);
    let r = d(row(
        "scores",
        "group:roster",
        GX,
        None,
        p,
        &[("head", 1)],
        &[0, 1],
    ));
    assert_eq!(r.seat_kind(), SeatKind::Offer);
    assert_eq!(r.conf(), Some(Conf::Group));
    assert_eq!(r.scope(), Some(&s("record")));
    assert_eq!(r.role(), Some(&s("founder")));
    assert_eq!(r.to(), &[key(0), key(1)]);
    assert!(!r.merge());
}

/// Kernel, 2026-12-01: a version is a founders' amendment only for an
/// INFRASTRUCTURE community whose founder set CHANGES from its head's (an
/// unchanged set is a plain record change); a plain community's and a
/// family's version never carry a role (any other stated role concludes
/// nothing); a family's FIRST version presents its `role: founder` members
/// as the `founder` duty entry (the wire carries no `duty_holders`).
#[test]
fn founders_amendment_only_on_a_changed_set_and_never_on_a_family() {
    let later = |kind: &str, head_founders: Option<Vec<String>>| {
        let (kind, subkind) = match kind {
            "infrastructure" => ("community", Some("infrastructure")),
            k => (k, None),
        };
        let mut p = vec![
            ("group_kind", t(kind)),
            ("group", t(GX)),
            ("version", Value::Uint(2)),
            (
                "members",
                Value::Array(vec![
                    member(0, Some("founder")),
                    member(1, Some("founder")),
                    member(2, None),
                ]),
            ),
            ("consensus_protocol", t("majority")),
        ];
        if let Some(sk) = subkind {
            p.push(("cohort_subkind", t(sk)));
        }
        derived(
            row(
                "scores",
                "group:roster",
                GX,
                None,
                m(p),
                &[("head", 1)],
                &[0, 1],
            ),
            &SeatCtx {
                head_founders,
                ..Default::default()
            },
        )
    };
    // Infrastructure, unchanged (any order): a plain record change.
    let r = later("infrastructure", Some(vec![key(1), key(0)]));
    assert_eq!(r.scope(), Some(&s("record")));
    assert_eq!(r.role(), None);
    // Infrastructure, changed: the amendment, `to` the founders.
    let r = later("infrastructure", Some(vec![key(0)]));
    assert_eq!(r.role(), Some(&s("founder")));
    assert_eq!(r.to(), &[key(0), key(1)]);
    // A plain community and a family: never a role, changed or not.
    for kind in ["community", "family"] {
        for h in [Some(vec![key(0)]), Some(vec![key(0), key(1)]), None] {
            let r = later(kind, h);
            assert_eq!(r.scope(), Some(&s("record")));
            assert_eq!(r.role(), None, "{kind}");
        }
    }
    // A family's first version: the founders as the `founder` entry.
    let r = d(roster_first(
        vec![
            ("group_kind", t("family")),
            (
                "members",
                Value::Array(vec![member(0, Some("founder")), member(1, None)]),
            ),
            ("consensus_protocol", t("founder_only")),
        ],
        &[0, 1],
    ));
    assert_eq!(r.duty_holders(), &[(s("founder"), vec![key(0)])]);
    // A community's first version derives none from roles.
    let r = d(roster_first(
        vec![(
            "members",
            Value::Array(vec![member(0, Some("founder")), member(1, None)]),
        )],
        &[0, 1],
    ));
    assert!(r.duty_holders().is_empty());
}

#[test]
fn one_head_version_is_never_a_merge_and_two_heads_always() {
    let mk = |refs: &[(&str, u8)]| {
        let p = m(vec![
            ("group_kind", t("community")),
            ("group", t(GX)),
            ("version", Value::Uint(2)),
            ("members", Value::Array(vec![member(0, Some("founder"))])),
            ("consensus_protocol", t("majority")),
        ]);
        d(row("scores", "group:roster", GX, None, p, refs, &[0]))
    };
    let one = mk(&[("head", 1)]);
    assert!(!one.merge());
    let two = mk(&[("head", 1), ("further_heads", 2)]);
    assert!(two.merge());
    assert_eq!(two.scope(), Some(&s("member")));
    assert_eq!(two.role(), None);
    assert_eq!(two.merge_members(), &[key(0)]);
}

#[test]
fn quarantine_slashing_takedown_reconsideration() {
    let q = d(row(
        "scores",
        "quarantine:{state}",
        &key(4),
        Some(&key(0)),
        m(vec![("dimension", t("quarantine:withhold:v1"))]),
        &[],
        &[0],
    ));
    assert_eq!(q.seat_kind(), SeatKind::Quarantine);
    assert_eq!(q.family_param(), Some(&s("withhold")));
    assert_eq!(q.target_key(), Some(&key(4)));
    let rel = d(row(
        "supersedes",
        "quarantine:{state}",
        &key(4),
        Some(&key(0)),
        m(vec![("dimension", t("quarantine:release:v1"))]),
        &[("target", 5)],
        &[0],
    ));
    assert_eq!(rel.seat_kind(), SeatKind::Quarantine);
    assert_eq!(rel.target(), Some(&rid(5)));
    assert_eq!(rel.of(), None);
    let sl = d(row(
        "scores",
        "slashing:{outcome}",
        &key(4),
        Some(&key(0)),
        m(vec![("dimension", t("slashing:proven_rogue:v1"))]),
        &[],
        &[0],
    ));
    assert_eq!(sl.seat_kind(), SeatKind::Slashing);
    assert_eq!(sl.outcome(), Some(&s("proven_rogue")));
    assert_eq!(sl.target_key(), Some(&key(4)));
    let ctx = SeatCtx {
        takedown_of: Some(rid(9)),
        ..Default::default()
    };
    let tk = derived(
        row(
            "scores",
            "takedown_notice:{basis}",
            "x",
            Some(&key(0)),
            m(vec![("dimension", t("takedown_notice:dmca:v1"))]),
            &[],
            &[0],
        ),
        &ctx,
    );
    assert_eq!(tk.seat_kind(), SeatKind::TakedownNotice);
    assert_eq!(tk.family_param(), Some(&s("dmca")));
    assert_eq!(tk.of(), Some(&rid(9)));
    let rc = d(row(
        "scores",
        "reconsideration:{grounds}",
        "x",
        Some(&key(0)),
        m(vec![
            ("dimension", t("reconsideration:error:v1")),
            ("outcome", t("reversed")),
        ]),
        &[("also:cites", 7)],
        &[0],
    ));
    assert_eq!(rc.seat_kind(), SeatKind::Reconsideration);
    assert_eq!(rc.family_param(), Some(&s("error")));
    assert_eq!(rc.outcome(), Some(&s("reversed")));
    assert_eq!(rc.cites(), &[rid(7)]);
}

#[test]
fn subjects_and_table_inputs_pass_through() {
    let ctx = SeatCtx {
        policy: Some(s("duty_confer")),
        counted: Some(s("duty")),
        over: Some(Obj::Key(key(1))),
        need: Some(2),
        regime: Some(s("r1")),
        ..Default::default()
    };
    let r = derived(
        row(
            "scores",
            "chat:.kind",
            "x",
            Some(&key(0)),
            m(vec![("subject_key_ids", texts(&[&key(1), &key(2)]))]),
            &[],
            &[0],
        ),
        &ctx,
    );
    assert_eq!(r.seat_kind(), SeatKind::Other);
    assert_eq!(r.subjects(), &[key(1), key(2)]);
    assert_eq!(r.policy(), Some(&s("duty_confer")));
    assert_eq!(r.counted(), Some(&s("duty")));
    assert_eq!(r.over(), Some(Obj::Key(key(1))));
    assert_eq!(r.need(), Some(2));
    assert_eq!(r.regime(), Some(&s("r1")));
}

#[test]
fn absent_wire_source_gives_the_absent_value() {
    let r = d(row(
        "recants",
        "chat:.kind",
        "x",
        Some(&key(0)),
        m(vec![]),
        &[],
        &[0],
    ));
    assert_eq!(r.seat_kind(), SeatKind::Other);
    assert!(r.to().is_empty() && r.scope().is_none() && r.obj().is_none() && r.conf().is_none());
    assert!(r.consensus_protocol().is_none() && !r.dissolves() && !r.merge() && !r.lifts());
}

#[test]
fn counted_receipt_over_one_act_carries_that_acts_own_head() {
    let ctx = SeatCtx {
        receipt_heads: vec![(rid(3), vec![rid(10)]), (rid(4), vec![rid(11), rid(12)])],
        ..Default::default()
    };
    let r = derived(
        row(
            "scores",
            "act:ack",
            GX,
            None,
            m(vec![]),
            &[("also:ack", 4)],
            &[0, 1],
        ),
        &ctx,
    );
    assert_eq!(r.of(), Some(&rid(4)));
    assert_eq!(r.head(), &[rid(11), rid(12)]);
}

#[test]
fn rotation_is_presented_from_the_ctx() {
    let ctx = SeatCtx {
        rotation: Some((key(1), key(2))),
        key_record_role: Some(KeyRecordRole::Registered),
        ..Default::default()
    };
    let r = derived(
        row(
            "scores",
            "key:record",
            &key(2),
            Some(&key(2)),
            m(vec![]),
            &[],
            &[2, 1],
        ),
        &ctx,
    );
    assert_eq!(r.rotates(), Some((&key(1), &key(2))));
    assert_eq!(
        d_reg(row(
            "scores",
            "key:record",
            &key(2),
            Some(&key(2)),
            m(vec![]),
            &[],
            &[2]
        ))
        .rotates(),
        None
    );
}

/// Kernel 0.11 asks "held first?" beside a rotation too. The key that ended is
/// the OLD one: its statement on the row against its own statement on the
/// rotation record, which the new key signs as well. The new key's instants say
/// nothing, and equal or unknown instants are not first.
#[test]
fn held_first_beside_a_rotation_compares_the_old_keys_statements() {
    let ctx = SeatCtx {
        rotation: Some((key(1), key(2))),
        key_record_role: Some(KeyRecordRole::Registered),
        ..Default::default()
    };
    let of = |signers: &[u8], held: &[Option<i64>]| {
        let mut r = derived(
            row(
                "scores",
                "key:record",
                &key(2),
                Some(&key(2)),
                m(vec![]),
                &[],
                signers,
            ),
            &ctx,
        );
        for (who, us) in signers.iter().zip(held) {
            for v in r.voices.iter_mut().filter(|v| v.key == key(*who)) {
                v.first_held_us = *us;
            }
        }
        r
    };
    for (what, act, end, want) in [
        ("before the old key's", Some(10), [Some(5), Some(20)], true),
        ("after the old key's", Some(10), [Some(30), Some(9)], false),
        ("the same instant", Some(10), [Some(5), Some(10)], false),
        ("the act's is unknown", None, [Some(5), Some(20)], false),
        ("the end's is unknown", Some(10), [Some(20), None], false),
    ] {
        let end = of(&[2, 1], &end);
        assert_eq!(of(&[1], &[act]).held_first(&end), want, "{what}");
        assert!(
            !of(&[3], &[act]).held_first(&end),
            "{what}: a row the old key did not sign"
        );
    }
}

#[test]
fn own_key_delegation_is_conf_own_over_the_signers_key() {
    let r = d(delegates(Some(&key(0)), &["key"], &[], vec![], &[0]));
    assert_eq!(r.conf(), Some(Conf::Own));
    assert_eq!(r.obj(), Some(Obj::Key(key(0))));
}

/// Every kind that seats or ends a seat carries a `conf`. Kinds that
/// legitimately have none: Accept, Withdraw, Decline, Ballot, a single-voice
/// Ack, Quarantine/Slashing/TakedownNotice/Reconsideration, Other.
#[test]
fn seating_kinds_never_leave_conf_none() {
    let rows = vec![
        d(roster_first(vec![], &[0])),
        d(owner_binding(7, 0)),
        d_reg(row(
            "scores",
            "key:record",
            &key(3),
            Some(&key(3)),
            m(vec![]),
            &[],
            &[3],
        )),
        d(row(
            "scores",
            "key:revocation",
            &key(3),
            Some(&key(3)),
            m(vec![]),
            &[],
            &[3],
        )),
        d_with(
            row(
                "scores",
                "identity:occurrence",
                &key(1),
                Some(&key(1)),
                m(vec![
                    ("identity_key_id", t(&key(1))),
                    ("occurrence_key_id", t(&key(2))),
                ]),
                &[],
                &[1, 2],
            ),
            &founding_ctx(),
        ),
        d(membership("widening", vec![], &[("head", 1)], None, &[0])),
        d(membership("removal", vec![], &[("head", 1)], None, &[0])),
        d(row(
            "scores",
            "ballot:moderator_acceptance",
            &key(2),
            None,
            m(vec![]),
            &[],
            &[2, 0],
        )),
        d(row(
            "withdraws",
            "membership:{stage}",
            &key(5),
            None,
            m(vec![]),
            &[("target", 4)],
            &[0, 1],
        )),
    ];
    for r in rows {
        assert!(
            matches!(r.seat_kind(), SeatKind::Offer | SeatKind::Unseat),
            "{:?}",
            r.seat_kind()
        );
        assert!(r.conf().is_some(), "{:?} has no conf", r.seat_kind());
    }
}

// ---------------------------------------------------------------------------
// Oracle: the crate's `person_keys` cases, `tests/fixtures/kernel/key_person.json`
// (vendored from the crate at tag kernel-v0.5.5, commit 93c6a81; sha256
// fffb87cb2883b327e5896832530aa496fae271ee7bd7c2bd48e4cfc2c0f941ee).
// EVERY case whose rows persist presents is run: each row is built as a wire
// row, presented through `derive`, concluded by the crate's `seat::conclude`
// with the store's own cut and the law of persist's vendored tables (`seat_law`), and
// `seat::person_keys` must equal the fixture's `keys`. A case persist cannot
// present is named in `NOT_PRESENTED` with its reason, never skipped silently.
// No key view is supplied (the crate's default; no key-lane rows here).
// ---------------------------------------------------------------------------

const KEY_PERSON: &str = include_str!("fixtures/kernel/key_person.json");
/// The crate's own `key_person.json` at the pinned tag (kernel-v0.8.1). Where
/// it holds a case of the same name with the same rows and a different
/// answer, the Kernel changed that answer since 0.5.5, and the oracle asks
/// for the tag's: today `G1` (every founding record of a key is its one
/// genesis head, CC 3.3.6.4).
const KEY_PERSON_AT_PIN: &str = include_str!("vectors/kernel_expected/key_person.json");

/// The tag's answer for `case`: the tag's case of the same name (or the same
/// name with the bracketed note the Kernel adds to a changed answer) whose
/// rows, refs and person are the old case's.
fn answer_at_pin<'a>(
    at_pin: &'a [serde_json::Value],
    case: &'a serde_json::Value,
) -> &'a serde_json::Value {
    let name = case["name"].as_str().expect("name");
    let same_world = |c: &serde_json::Value| {
        c["rows"] == case["rows"] && c["refs"] == case["refs"] && c["person"] == case["person"]
    };
    at_pin
        .iter()
        .find(|c| {
            c["name"].as_str().is_some_and(|n| {
                n == name
                    || n.strip_prefix(name)
                        .is_some_and(|rest| rest.starts_with(" ["))
            }) && same_world(c)
        })
        .map_or(&case["keys"], |c| &c["keys"])
}
const POLICY: &str = include_str!("../src/federation/namespace/governance_policy.json");
const ACTS: &str = include_str!("../src/federation/namespace/governance_policy_acts.tsv");

/// Cases persist does not present, by fixture name, with the reason.
const NOT_PRESENTED: [(&str, &str); 3] = [
    (
        "a person whose genesis key revoked itself has no live key",
        "kernel-v0.7.4 changed this answer (the person keeps its devices; Kernel's \
         persons.json keys_genesis_revoked); its 0.7.4 key_person.json has a row format this \
         oracle does not read yet. The 0.7.4 answer is replayed by ask_seats (persons_074)",
    ),
    (
        "r96: after p1's eviction and its rival founding, p1's live keys are its two devices",
        "carries a community roster record (`gc`, scope member) as a person-count world: a group:roster row with its own payload, not a self roster row",
    ),
    (
        "r99 D3, the reader's line: a fresh reader holding the rival waits: no live key",
        "same community roster record `gc`; and a reader's line (`for_reader`), not `person_keys`",
    ),
];

fn jstr(j: &serde_json::Value, k: &str) -> Option<String> {
    j.get(k).and_then(|v| v.as_str()).map(str::to_owned)
}

fn jstrs(j: &serde_json::Value, k: &str) -> Vec<String> {
    j.get(k)
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// The store's own cut, with nothing beside the rows. (The crate's bare `SeatCut` reads
/// every room as locked: Kernel 0.13.)
fn cut() -> PersistCut<'static> {
    PersistCut {
        key_view: None,
        trust_root: None,
        links: None,
        held_records: &[],
        rosters: Default::default(),
    }
}

fn the_law() -> SeatLaw {
    seat_law(POLICY, ACTS).expect("the vendored tables give the law")
}

#[test]
fn oracle_every_self_scope_person_keys_case_through_the_crate() {
    let fx: serde_json::Value = serde_json::from_str(KEY_PERSON).expect("fixture");
    let cases = fx["person_keys"].as_array().expect("cases");
    let at_pin: serde_json::Value = serde_json::from_str(KEY_PERSON_AT_PIN).expect("tag file");
    let at_pin = at_pin["person_keys"].as_array().expect("tag cases");
    let law = the_law();
    let (mut ran, mut named) = (0usize, Vec::new());
    for case in cases {
        let cname = jstr(case, "name").expect("name");
        if let Some((n, _)) = NOT_PRESENTED.iter().find(|(n, _)| *n == cname) {
            named.push(*n);
            continue;
        }
        let fixture_rows = case["rows"].as_array().expect("rows");
        let ids: Vec<String> = fixture_rows
            .iter()
            .map(|r| jstr(r, "id").expect("id"))
            .collect();
        let id_of = |n: &str| rid(1 + ids.iter().position(|x| x == n).expect("known row") as u8);
        let mut names: Vec<String> = vec![jstr(case, "person").expect("person")];
        for r in fixture_rows {
            for k in std::iter::once(jstr(r, "signer").expect("signer"))
                .chain(jstrs(r, "cosigners"))
                .chain(jstrs(r, "to"))
            {
                if !names.contains(&k) {
                    names.push(k);
                }
            }
        }
        let num = |n: &str| names.iter().position(|x| x == n).expect("known key") as u8;
        let key_of = |n: &str| key(num(n));
        // A row's founding row: the row its `obj` digest names in `refs`.
        let founding_of = |fr: &serde_json::Value| -> Option<RowId> {
            let o = fr.get("obj")?.as_array()?;
            let k = format!("{}|{}", o.first()?.as_i64()?, o.get(1)?.as_str()?);
            case["refs"].get(&k)?.as_str().map(id_of)
        };
        let genesis_of = |fr: &serde_json::Value| -> String {
            let f = founding_of(fr).expect("a founding row");
            let fname = &ids[(f.0[0] - 1) as usize];
            let frow = fixture_rows
                .iter()
                .find(|r| jstr(r, "id").as_deref() == Some(fname))
                .expect("founding row in case");
            jstr(frow, "signer").expect("signer")
        };

        let mut rows: Vec<PRow> = Vec::new();
        for fr in fixture_rows {
            let name = jstr(fr, "id").expect("id");
            let signer = jstr(fr, "signer").expect("signer");
            let scope = jstr(fr, "scope").expect("scope");
            let conf = jstr(fr, "conf").expect("conf");
            let kind = jstr(fr, "kind").expect("kind");
            let mut voices: Vec<u8> = vec![num(&signer)];
            voices.extend(jstrs(fr, "cosigners").iter().map(|c| num(c)));
            let head: Vec<(&str, u8)> = jstrs(fr, "head")
                .iter()
                .map(|h| ("head", id_of(h).0[0]))
                .collect();
            let (mut r, ctx) = match (scope.as_str(), conf.as_str(), kind.as_str()) {
                ("self", "self", "offer") => (
                    row(
                        "scores",
                        "key:record",
                        &key_of(&signer),
                        Some(&key_of(&signer)),
                        m(vec![]),
                        &[],
                        &voices,
                    ),
                    SeatCtx {
                        key_record_role: Some(KeyRecordRole::GenesisFirst),
                        ..Default::default()
                    },
                ),
                ("key", "self", "offer") => (
                    row(
                        "scores",
                        "key:record",
                        &key_of(&signer),
                        Some(&key_of(&signer)),
                        // The fixture row's `identity` types the record.
                        m(vec![(
                            "identity_type",
                            Value::Array(jstrs(fr, "identity").iter().map(|x| t(x)).collect()),
                        )]),
                        &[],
                        &voices,
                    ),
                    SeatCtx {
                        key_record_role: Some(KeyRecordRole::RoomFirst),
                        ..Default::default()
                    },
                ),
                ("registered", "self", "offer") => (
                    row(
                        "scores",
                        "key:record",
                        &key_of(&signer),
                        Some(&key_of(&signer)),
                        m(vec![]),
                        &[],
                        &voices,
                    ),
                    SeatCtx {
                        key_record_role: Some(KeyRecordRole::Registered),
                        ..Default::default()
                    },
                ),
                ("registered", "self", "unseat") => (
                    row(
                        "scores",
                        "key:revocation",
                        &key_of(&signer),
                        Some(&key_of(&signer)),
                        m(vec![]),
                        &[],
                        &voices,
                    ),
                    SeatCtx::default(),
                ),
                ("self" | "key", "group", "offer" | "unseat") => {
                    let family = if kind == "unseat" {
                        "identity:occurrence_revocation"
                    } else {
                        "identity:occurrence"
                    };
                    (
                        row(
                            "scores",
                            family,
                            &key_of(&signer),
                            None,
                            m(vec![
                                ("identity_key_id", t(&key_of(&genesis_of(fr)))),
                                ("occurrence_key_id", t(&key_of(&jstrs(fr, "to")[0]))),
                            ]),
                            &head,
                            &voices,
                        ),
                        SeatCtx {
                            self_roster_founding: founding_of(fr),
                            policy: jstr(fr, "policy"),
                            counted: jstr(fr, "counted"),
                            founding_carries_room: scope == "key",
                            ..Default::default()
                        },
                    )
                }
                other => panic!("case {cname}: row {name} has a shape not listed: {other:?}"),
            };
            r.id = id_of(&name);
            let r = derived(r, &ctx);
            // Cell for cell against the fixture's own row.
            let want_kind = if kind == "unseat" {
                SeatKind::Unseat
            } else {
                SeatKind::Offer
            };
            let want_conf = if conf == "group" {
                Conf::Group
            } else {
                Conf::Own
            };
            assert_eq!(r.seat_kind(), want_kind, "{cname}/{name}: kind");
            assert_eq!(r.conf(), Some(want_conf), "{cname}/{name}: conf");
            assert_eq!(r.scope(), Some(&scope), "{cname}/{name}: scope");
            let to: Vec<String> = jstrs(fr, "to").iter().map(|k| key_of(k)).collect();
            assert_eq!(r.to(), to.as_slice(), "{cname}/{name}: to");
            let mut cos: Vec<String> = jstrs(fr, "cosigners").iter().map(|k| key_of(k)).collect();
            cos.sort();
            assert_eq!(r.cosigners(), cos.as_slice(), "{cname}/{name}: cosigners");
            let want_head: Vec<RowId> = jstrs(fr, "head").iter().map(|h| id_of(h)).collect();
            assert_eq!(r.head(), want_head.as_slice(), "{cname}/{name}: head");
            if scope == "self" || scope == "key" {
                let want_obj = if conf == "self" {
                    id_of(&name)
                } else {
                    founding_of(fr).expect("obj")
                };
                assert_eq!(r.obj(), Some(Obj::Row(want_obj)), "{cname}/{name}: obj");
            }
            rows.push(r);
        }
        let c = conclude(kept(&rows, |_| true), &law, &cut(), &|_| true, None);
        let person = jstr(case, "person").expect("person");
        let got = person_keys(&c, &law, &cut(), &key_of(&person));
        let want: BTreeSet<String> = answer_at_pin(at_pin, case)
            .as_array()
            .expect("keys")
            .iter()
            .map(|k| key_of(k.as_str().expect("key")))
            .collect();
        assert_eq!(got, want, "person_keys: {cname}");
        ran += 1;
    }
    let mut want_named: Vec<&str> = NOT_PRESENTED.iter().map(|(n, _)| *n).collect();
    want_named.sort_unstable();
    named.sort_unstable();
    assert_eq!(named, want_named, "every listed case exists in the fixture");
    assert_eq!(ran + named.len(), cases.len());
    assert!(ran >= 12, "ran {ran} cases");
}

/// The ONE-ROW founding shape: the genesis `key:record` is itself the founding
/// row (no separate S1). The ADD half is the crate's own case: `tests/founding_record.rs`
/// `the_genesis_record_is_the_founding_row` at kernel-v0.5.1 asserts
/// `person_keys(G) = {G, D}` on this shape. The EVICTION half (a second device
/// joins, the first is evicted with the second cosigning: {genesis, device2}) is
/// NOT the crate's: it is derived by analogy with the crate's `person_keys[0]`.
#[test]
fn one_row_founding_record_adds_then_evicts_a_device() {
    let (g, dev) = (key(0), key(1));
    let mut rec = row("scores", "key:record", &g, Some(&g), m(vec![]), &[], &[0]);
    rec.id = rid(1);
    let rec = derived(
        rec,
        &SeatCtx {
            key_record_role: Some(KeyRecordRole::GenesisFirst),
            ..Default::default()
        },
    );
    // One row, one id: the founding shape only.
    assert_eq!(rec.scope(), Some(&s("self")));
    assert_eq!(rec.obj(), Some(Obj::Row(rid(1))));
    assert_eq!(rec.conf(), Some(Conf::Own));
    assert_eq!(rec.to(), std::slice::from_ref(&g));
    assert!(rec.cosigners().is_empty());

    let payload = |k: &str| {
        m(vec![
            ("identity_key_id", t(&g)),
            ("occurrence_key_id", t(k)),
        ])
    };
    let ctx = |policy: &str| SeatCtx {
        self_roster_founding: Some(rid(1)),
        policy: Some(s(policy)),
        counted: Some(s("self")),
        ..Default::default()
    };
    let mut add = row(
        "scores",
        "identity:occurrence",
        &g,
        None,
        payload(&dev),
        &[("head", 1)],
        &[0, 1],
    );
    add.id = rid(2);
    let add = derived(add, &ctx("self_roster_add"));
    let law = the_law();
    let rows = vec![rec.clone(), add.clone()];
    let c = conclude(kept(&rows, |_| true), &law, &cut(), &|_| true, None);
    let got = person_keys(&c, &law, &cut(), &g);
    assert_eq!(
        got,
        BTreeSet::from([g.clone(), dev.clone()]),
        "after the add"
    );

    // A second device joins (as the crate's example: the roster cosigns the
    // eviction, the evicted key is no voice of it).
    let dev2 = key(2);
    let mut add2 = row(
        "scores",
        "identity:occurrence",
        &g,
        None,
        payload(&dev2),
        &[("head", 2)],
        &[0, 1, 2],
    );
    add2.id = rid(3);
    let add2 = derived(add2, &ctx("self_roster_add"));
    let mut ev = row(
        "scores",
        "identity:occurrence_revocation",
        &g,
        None,
        payload(&dev),
        &[("head", 3)],
        &[0, 2],
    );
    ev.id = rid(4);
    let ev = derived(ev, &ctx("self_roster_evict"));
    let rows = vec![rec, add, add2, ev];
    let c = conclude(kept(&rows, |_| true), &law, &cut(), &|_| true, None);
    let got = person_keys(&c, &law, &cut(), &g);
    assert_eq!(got, BTreeSet::from([g, dev2]), "after the eviction");
}

#[test]
fn a_key_record_without_its_role_is_not_presentable_and_renewal_is_other() {
    let mut r = row(
        "scores",
        "key:record",
        &key(0),
        Some(&key(0)),
        m(vec![]),
        &[],
        &[0],
    );
    assert_eq!(
        derive(&mut r, &SeatCtx::default()),
        Err(SeatPresentError::NoKeyRecordRole)
    );
    let renewal = derived(
        r,
        &SeatCtx {
            key_record_role: Some(KeyRecordRole::KeyLaneOnly),
            ..Default::default()
        },
    );
    assert_eq!(renewal.seat_kind(), SeatKind::Other);
    // A genesis-first record signed by another key founds nothing.
    let mut other = row(
        "scores",
        "key:record",
        &key(0),
        Some(&key(0)),
        m(vec![]),
        &[],
        &[4],
    );
    assert_eq!(
        derive(
            &mut other,
            &SeatCtx {
                key_record_role: Some(KeyRecordRole::GenesisFirst),
                ..Default::default()
            }
        ),
        Err(SeatPresentError::FoundingNotByItsKey)
    );
}

#[test]
fn an_occurrence_naming_the_genesis_key_seats_nothing() {
    let r = derived(
        row(
            "scores",
            "identity:occurrence",
            &key(1),
            None,
            m(vec![
                ("identity_key_id", t(&key(1))),
                ("occurrence_key_id", t(&key(1))),
            ]),
            &[],
            &[1],
        ),
        &SeatCtx::default(),
    );
    assert_eq!(r.seat_kind(), SeatKind::Other);
}

struct AllCount;
impl ciris_persist::present::k5::key_end::KeyView<RowId, String> for AllCount {
    fn counts(&self, _: &RowId, _: &String) -> bool {
        true
    }
}

/// `PersistCut` returns exactly what `SeatCut` returns for every delegated
/// method, over a sample of rows; only `key_view` is its own.
#[test]
fn persist_cut_delegates_everything_to_seat_cut() {
    let plain = cut();
    let rows = vec![
        d(roster_first(vec![], &[0, 1])),
        d(owner_binding(7, 0)),
        d_reg(row(
            "scores",
            "key:record",
            &key(3),
            Some(&key(3)),
            m(vec![]),
            &[],
            &[3],
        )),
        derived(
            row(
                "scores",
                "identity:occurrence",
                &key(1),
                None,
                m(vec![
                    ("identity_key_id", t(&key(1))),
                    ("occurrence_key_id", t(&key(2))),
                ]),
                &[("head", 3)],
                &[1, 2],
            ),
            &founding_ctx(),
        ),
    ];
    for r in &rows {
        assert_eq!(plain.on_slots(r), SeatCut.on_slots(r));
        assert_eq!(plain.cuts_of(r), SeatCut.cuts_of(r));
        assert_eq!(plain.says(r), SeatCut.says(r));
        assert_eq!(plain.need(r), SeatCut.need(r));
        assert_eq!(plain.rejects(r), SeatCut.rejects(r));
        assert_eq!(
            CutSpec::<PRow>::key_slot(&plain, &r.signer),
            CutSpec::<PRow>::key_slot(&SeatCut, &r.signer)
        );
        for q in &rows {
            assert_eq!(plain.is_voice_for(r, q), SeatCut.is_voice_for(r, q));
        }
    }
    assert!(plain.key_view().is_none() && plain.trust_root().is_none());
    let kv = AllCount;
    let with = PersistCut {
        key_view: Some(&kv),
        trust_root: None,
        links: None,
        held_records: &[],
        rosters: Default::default(),
    };
    assert!(with.key_view().is_some());
}

#[test]
fn an_occurrence_revocation_naming_the_genesis_key_is_a_real_unseat() {
    let r = derived(
        row(
            "scores",
            "identity:occurrence_revocation",
            &key(2),
            None,
            m(vec![
                ("identity_key_id", t(&key(1))),
                ("occurrence_key_id", t(&key(1))),
            ]),
            &[("head", 3)],
            &[2, 3],
        ),
        &SeatCtx {
            self_roster_founding: Some(rid(1)),
            ..Default::default()
        },
    );
    assert_eq!(r.seat_kind(), SeatKind::Unseat);
    assert_eq!(r.to(), &[key(1)]);
    assert_eq!(r.conf(), Some(Conf::Group));
    assert_eq!(r.obj(), Some(Obj::Row(rid(1))));
}

#[test]
fn delegates_to_over_a_room_follows_section_8() {
    let f = |g: &RowId| (*g == RowId([0; 32])).then(|| rid(1));
    let over_scope = |ctx: SeatCtx<'_>, refs: &[(&str, u8)], room: &str, scope: &str| {
        derived(
            delegates(
                Some(&key(0)),
                &[scope],
                refs,
                vec![("community_id", t(room))],
                &[0],
            ),
            &ctx,
        )
    };
    let over =
        |ctx: SeatCtx<'_>, refs: &[(&str, u8)], room: &str| over_scope(ctx, refs, room, "slash");
    // A duty under a wire `also.under` is a deputy's edge (CC 4.5.5): no seat,
    // also where the room's founding key signs, and for a duty the room's own
    // record declares.
    for (scope, declared, founds) in [
        ("moderate", vec![], false),
        ("takedown", vec![], true),
        ("review", vec![], false),
        ("slash", vec![], true),
        ("greet", vec![s("greet")], false),
    ] {
        let r = over_scope(
            SeatCtx {
                resolve_group: Some(&f),
                signer_founds_room: founds,
                room_duties: declared,
                ..Default::default()
            },
            &[("also:under", 9)],
            GX,
            scope,
        );
        assert_eq!(
            (r.seat_kind(), r.conf(), r.scope()),
            (SeatKind::Other, None, None),
            "{scope}"
        );
    }
    // Another scope under a wire `also.under`: Seat.
    let r = over_scope(
        SeatCtx {
            resolve_group: Some(&f),
            ..Default::default()
        },
        &[("also:under", 9)],
        GX,
        "detect:spam",
    );
    assert_eq!((r.conf(), r.under()), (Some(Conf::Seat), Some(&rid(9))));
    assert_eq!(r.obj(), Some(Obj::Row(rid(1))));
    // The room's founding key: Own.
    let r = over(
        SeatCtx {
            resolve_group: Some(&f),
            signer_founds_room: true,
            ..Default::default()
        },
        &[],
        GX,
    );
    assert_eq!(r.conf(), Some(Conf::Own));
    // No seat and not the founder: not a seat offer.
    let r = over(
        SeatCtx {
            resolve_group: Some(&f),
            ..Default::default()
        },
        &[],
        GX,
    );
    assert_eq!(r.seat_kind(), SeatKind::Other);
    assert_eq!(r.conf(), None);
    // A room that does not resolve is NOT the own-key arm: Other.
    let other_room = format!("group-{}", URL_SAFE_NO_PAD.encode([7u8; 32]));
    let r = over(
        SeatCtx {
            resolve_group: Some(&f),
            ..Default::default()
        },
        &[],
        &other_room,
    );
    assert_eq!(r.seat_kind(), SeatKind::Other);
    assert_eq!(r.obj(), None);
    // The resolver sees the 32 bytes, never the text.
    let seen = std::cell::RefCell::new(Vec::new());
    let spy = |g: &RowId| {
        seen.borrow_mut().push(*g);
        None
    };
    let _ = over(
        SeatCtx {
            resolve_group: Some(&spy),
            ..Default::default()
        },
        &[],
        GX,
    );
    let seen = seen.into_inner();
    assert!(
        !seen.is_empty() && seen.iter().all(|g| *g == RowId([0; 32])),
        "{seen:?}"
    );
}

#[test]
fn a_record_typed_agent_or_node_never_takes_the_founding_shape() {
    let typed = |types: &[&str], role: KeyRecordRole| {
        derived(
            row(
                "scores",
                "key:record",
                &key(3),
                Some(&key(3)),
                m(vec![("identity_type", texts(types))]),
                &[],
                &[3],
            ),
            &SeatCtx {
                key_record_role: Some(role),
                ..Default::default()
            },
        )
    };
    for types in [&["agent"][..], &["user", "agent"], &["user", "node"]] {
        let r = typed(types, KeyRecordRole::GenesisFirst);
        assert_eq!(r.scope(), Some(&s("registered")), "{types:?}");
        assert_eq!(r.obj(), Some(Obj::Key(key(3))), "{types:?}");
    }
    // A plain user record still founds.
    let r = typed(&["user"], KeyRecordRole::GenesisFirst);
    assert_eq!(r.scope(), Some(&s("self")));
    // A node's room key founds nothing; an agent's founds a voice of one key.
    assert_eq!(
        typed(&["node"], KeyRecordRole::RoomFirst).scope(),
        Some(&s("registered"))
    );
    assert_eq!(
        typed(&["agent"], KeyRecordRole::RoomFirst).scope(),
        Some(&s("key"))
    );
}

#[test]
fn an_agents_acceptance_is_scope_agent() {
    let acc = |agent: bool| {
        let f = |_: &RowId| Some(rid(1));
        let ctx = SeatCtx {
            resolve_group: Some(&f),
            subject_is_agent: agent,
            ..Default::default()
        };
        derived(
            row(
                "scores",
                "membership:{stage}",
                &key(5),
                Some(&key(5)),
                m(vec![
                    ("dimension", t("membership:acceptance:v1")),
                    ("group", t(GX)),
                ]),
                &[("answers", 4)],
                &[5],
            ),
            &ctx,
        )
    };
    assert_eq!(acc(true).scope(), Some(&s("agent")));
    assert_eq!(acc(false).scope(), Some(&s("member")));
}

/// A counted end of a duty is a Recall whatever its policy word, through the
/// crate's own `seat::act_of` (Kernel 0.6.26).
#[test]
fn a_counted_end_of_a_duty_is_read_by_the_body_it_counts() {
    use ciris_persist::present::k5::seat::{act_of, Act};
    let law = seat_law(POLICY, ACTS).expect("law");
    let founding = d(roster_first(vec![], &[0, 1]));
    let target = |policy: &str| {
        let ctx = SeatCtx {
            policy: Some(s(policy)),
            target_seat: Some(TargetSeat {
                to: vec![key(0)],
                scope: Some(s("moderate")),
                obj: Some(Obj::Row(founding.id)),
            }),
            ..Default::default()
        };
        derived(
            row(
                "withdraws",
                "membership:{stage}",
                &key(5),
                None,
                m(vec![]),
                &[("target", 4)],
                &[0, 1],
            ),
            &ctx,
        )
    };
    let get = |i: &RowId| (*i == founding.id).then_some(&founding);
    let act = |policy: &str| act_of(&law, &get, &target(policy)).map(|(a, _, _)| a);
    // Kernel 0.6.26: every counted unseat of a duty seat is a Recall.
    assert_eq!(act("duty_withdraw"), Some(Act::Recall));
    assert_eq!(act("moderator_recall"), Some(Act::Recall));
}
