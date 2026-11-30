//! Lane SEAT: `SeatRow` for `PRow` (WIRE_MAP.md 6.1, 7.2). Rows are built by
//! hand (raw fields + payload), `derive`d, and read through the trait.

use ciris_persist::federation::edition2::names::{Name, RowId};
use ciris_persist::present::k5::cut::CutSpec;
use ciris_persist::present::k5::layers::kept;
use ciris_persist::present::k5::seat::{conclude, SeatLaw, Seats};
use ciris_persist::present::k5::seat::{Conf, Obj, SeatKind, SeatRow};
use ciris_persist::present::seat::{
    derive, split_acks, split_resignations, split_scopes, SeatCtx, TargetSeat,
};
use ciris_persist::present::{PRow, PVoice};
use ciris_verify_core::cde::Value;
use ciris_verify_core::namespace_match::family_id;
use std::collections::BTreeSet;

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
    }
}

fn derived(mut r: PRow, ctx: &SeatCtx<'_>) -> PRow {
    derive(&mut r, ctx);
    r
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
        ("group", t("group-X")),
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
    row("scores", "group:roster", "group-X", None, m(p), &[], voices)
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
    let f = |g: &str| (g == "group-X").then(|| rid(1));
    let ctx = SeatCtx {
        resolve_group: Some(&f),
        ..Default::default()
    };
    let p = m(vec![
        ("group_kind", t("community")),
        ("group", t("group-X")),
        ("version", Value::Uint(2)),
        ("members", Value::Array(vec![member(0, None)])),
        ("consensus_protocol", t("unanimous")),
        ("dissolved_at", Value::Uint(5)),
    ]);
    let r = derived(
        row(
            "scores",
            "group:roster",
            "group-X",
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
        ("group", t("group-X")),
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
        "group-X",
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
        ("group", t("group-X")),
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
    let f = |_: &str| Some(rid(1));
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
fn decline_is_a_withdrawal_of_what_it_answers() {
    let r = d(membership(
        "decline",
        vec![],
        &[("answers", 4)],
        Some(&key(5)),
        &[5],
    ));
    assert_eq!(r.seat_kind(), SeatKind::Withdraw);
    assert_eq!(r.target(), Some(&rid(4)));
}

#[test]
fn election_decline_is_a_decline() {
    let ctx = SeatCtx {
        answered_is_election_opening: true,
        ..Default::default()
    };
    let r = derived(
        membership("decline", vec![], &[("answers", 4)], Some(&key(5)), &[5]),
        &ctx,
    );
    assert_eq!(r.seat_kind(), SeatKind::Decline);
    assert_eq!(r.of(), Some(&rid(4)));
    assert!(r.head().is_empty());
    assert_eq!(r.target(), None);
}

#[test]
fn resignation_is_a_withdrawal_with_the_bridge_targets() {
    let ctx = SeatCtx {
        resignation_targets: vec![rid(6)],
        ..Default::default()
    };
    let r = derived(
        membership("resignation", vec![], &[("head", 1)], Some(&key(5)), &[5]),
        &ctx,
    );
    assert_eq!(r.seat_kind(), SeatKind::Withdraw);
    assert_eq!(r.target(), Some(&rid(6)));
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
fn resignation_over_two_stays_splits_one_row_per_stay() {
    let ctx = SeatCtx {
        resignation_targets: vec![rid(6), rid(7)],
        ..Default::default()
    };
    let r = derived(
        membership("resignation", vec![], &[("head", 1)], Some(&key(5)), &[5]),
        &ctx,
    );
    assert_eq!(r.target(), None);
    let rows = split_resignations(&r);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].target(), Some(&rid(6)));
    assert_eq!(rows[1].target(), Some(&rid(7)));
    assert_eq!(rows[0].id, rows[1].id);
}

#[test]
fn proposal_and_keeps_are_other() {
    let r = d(membership(
        "proposal",
        vec![],
        &[("head", 1)],
        Some(&key(0)),
        &[0],
    ));
    assert_eq!(r.seat_kind(), SeatKind::Other);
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
fn delegates_to_group_arm_is_counted_and_split_by_token() {
    let f = |_: &str| Some(rid(1));
    let ctx = SeatCtx {
        resolve_group: Some(&f),
        ..Default::default()
    };
    let r = derived(
        delegates(
            None,
            &["slash", "sub_delegation", "takedown"],
            &[("head", 1)],
            vec![("community_id", t("group-X"))],
            &[0, 1],
        ),
        &ctx,
    );
    assert_eq!(r.seat_kind(), SeatKind::Offer);
    assert_eq!(r.conf(), Some(Conf::Group));
    assert_eq!(r.to(), &[key(7)]);
    assert!(r.sub());
    assert_eq!(r.obj(), Some(Obj::Row(rid(1))));
    let rows = split_scopes(&r);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].scope(), Some(&s("slash")));
    assert_eq!(rows[1].scope(), Some(&s("takedown")));
    assert_eq!(rows[0].id, rows[1].id);
    assert!(rows.iter().all(|x| x.sub()));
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
    assert_eq!(r.conf(), Some(Conf::Seat));
    assert_eq!(r.under(), Some(&rid(9)));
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

#[test]
fn owner_binding_is_the_kernels_shape() {
    // Kernel's own binding: signer the node, `to` [owner], owner a cosigner,
    // scope owner, object Key(node), Conf::Own.
    let r = d(owner_binding(7, 0));
    assert_eq!(r.seat_kind(), SeatKind::Offer);
    assert_eq!(r.signer, key(7));
    assert_eq!(r.to(), &[key(0)]);
    assert_eq!(r.cosigners(), &[key(0)]);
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
    let rows = vec![d(owner_binding(7, 0))];
    let law = SeatLaw::default();
    let c = conclude(kept(&rows, |_| true), &law, &KeyCut, &|_| true, None);
    assert!(c.concluded(0));
    let seats = Seats::new(&c, &law, &KeyCut, None);
    assert_eq!(seats.owner(&key(7)), Some(key(0)));
}

#[test]
fn key_record_registers_and_flags_agents() {
    let p = |ty: &[&str]| m(vec![("identity_type", texts(ty))]);
    let r = d(row(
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
    let r = d(row(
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

#[test]
fn occurrence_and_its_revocation() {
    let p = m(vec![
        ("identity_key_id", t(&key(1))),
        ("occurrence_key_id", t(&key(2))),
    ]);
    let r = d(row(
        "scores",
        "identity:occurrence",
        &key(1),
        Some(&key(1)),
        p.clone(),
        &[],
        &[1, 2],
    ));
    assert_eq!(r.seat_kind(), SeatKind::Offer);
    assert_eq!(r.scope(), Some(&s("key")));
    assert_eq!(r.to(), &[key(2)]);
    assert_eq!(r.obj(), Some(Obj::Key(key(1))));
    assert_eq!(r.conf(), Some(Conf::Own));
    let r = d(row(
        "scores",
        "identity:occurrence_revocation",
        &key(1),
        None,
        p,
        &[],
        &[1, 4],
    ));
    assert_eq!(r.seat_kind(), SeatKind::Unseat);
    assert_eq!(r.to(), &[key(2)]);
    assert_eq!(r.conf(), Some(Conf::Group));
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
}

#[test]
fn single_voice_ack_splits_per_act() {
    let r = d(row(
        "scores",
        "act:ack",
        &key(0),
        Some(&key(0)),
        m(vec![]),
        &[("also:ack", 3), ("also:ack", 4)],
        &[0],
    ));
    assert_eq!(r.seat_kind(), SeatKind::Ack);
    assert_eq!(r.of(), None);
    let rows = split_acks(&r);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].of(), Some(&rid(3)));
    assert_eq!(rows[1].of(), Some(&rid(4)));
    assert_eq!(rows[0].id, rows[1].id);
}

#[test]
fn counted_ack_is_a_group_receipt_of_the_body() {
    let f = |_: &str| Some(rid(1));
    let ctx = SeatCtx {
        resolve_group: Some(&f),
        receipt_heads: vec![(rid(3), vec![rid(2)])],
        ..Default::default()
    };
    let r = derived(
        row(
            "scores",
            "act:ack",
            "group-X",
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

#[test]
fn election_opening_ballot_decline_seating_receipt() {
    let f = |_: &str| Some(rid(1));
    let ctx = SeatCtx {
        resolve_group: Some(&f),
        ..Default::default()
    };
    // Opening: counted, over the room, cites the one seat end.
    let o = derived(
        row(
            "scores",
            "ballot:moderator_opening",
            "group-X",
            None,
            m(vec![("dimension", t("ballot:moderator_opening:v1"))]),
            &[("head", 1), ("further_heads", 2), ("also:cites", 9)],
            &[0, 1],
        ),
        &ctx,
    );
    assert_eq!(o.seat_kind(), SeatKind::ElectionOpen);
    assert_eq!(o.conf(), Some(Conf::Group));
    assert_eq!(o.obj(), Some(Obj::Row(rid(1))));
    assert_eq!(o.head(), &[rid(1), rid(2)]);
    assert_eq!(o.cites(), &[rid(9)]);
    assert_eq!(o.policy(), Some(&s("election_open")));
    // Zero or several cites: empty, so it concludes nothing.
    let none = d(row(
        "scores",
        "ballot:moderator_opening",
        "group-X",
        None,
        m(vec![]),
        &[("head", 1)],
        &[0],
    ));
    assert!(none.cites().is_empty());
    let two = d(row(
        "scores",
        "ballot:moderator_opening",
        "group-X",
        None,
        m(vec![]),
        &[("head", 1), ("also:cites", 8), ("also:cites", 9)],
        &[0],
    ));
    assert!(two.cites().is_empty());
    // Ballot names the opening under refs.answers.
    let b = d(row(
        "scores",
        "ballot:moderator",
        &key(0),
        Some(&key(0)),
        m(vec![("ranks", texts(&[&key(2), &key(3)]))]),
        &[("answers", 6)],
        &[0],
    ));
    assert_eq!(b.seat_kind(), SeatKind::Ballot);
    assert_eq!(b.ranking(), &[key(2), key(3)]);
    assert_eq!(b.of(), Some(&rid(6)));
    assert!(b.cites().is_empty() && b.head().is_empty());
    // Decline answering the opening.
    let dctx = SeatCtx {
        answered_is_election_opening: true,
        ..Default::default()
    };
    let dc = derived(
        membership("decline", vec![], &[("answers", 6)], Some(&key(5)), &[5]),
        &dctx,
    );
    assert_eq!(dc.seat_kind(), SeatKind::Decline);
    assert_eq!(dc.of(), Some(&rid(6)));
    assert!(dc.head().is_empty() && dc.target().is_none());
    // Seating: answers the opening, cites each ballot/withdrawal/decline.
    let a = d(row(
        "scores",
        "ballot:moderator_acceptance",
        &key(2),
        None,
        m(vec![]),
        &[
            ("answers", 6),
            ("also:cites", 8),
            ("also:cites", 7),
            ("head", 1),
        ],
        &[2, 0],
    ));
    assert_eq!(a.seat_kind(), SeatKind::Offer);
    assert_eq!(a.scope(), Some(&s("moderate")));
    assert_eq!(a.conf(), Some(Conf::Group));
    assert_eq!(a.policy(), Some(&s("moderator_election")));
    assert_eq!(a.to(), &[key(2)]);
    assert_eq!(a.of(), Some(&rid(6)));
    assert_eq!(a.cites(), &[rid(8), rid(7)]);
    assert_eq!(a.head(), &[rid(1)]);
    // Receipt: act:ack naming the seating, no head.
    let rc = d(row(
        "scores",
        "act:ack",
        &key(0),
        Some(&key(0)),
        m(vec![]),
        &[("also:ack", 20)],
        &[0],
    ));
    assert_eq!(rc.seat_kind(), SeatKind::Ack);
    assert_eq!(split_acks(&rc)[0].of(), Some(&rid(20)));
    assert_eq!(rc.of(), Some(&rid(20)));
    assert!(rc.head().is_empty() && rc.cites().is_empty());
}

#[test]
fn founders_amendment_names_every_founder() {
    let p = m(vec![
        ("group_kind", t("community")),
        ("group", t("group-X")),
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
        "group-X",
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

#[test]
fn one_head_version_is_never_a_merge_and_two_heads_always() {
    let mk = |refs: &[(&str, u8)]| {
        let p = m(vec![
            ("group_kind", t("community")),
            ("group", t("group-X")),
            ("version", Value::Uint(2)),
            ("members", Value::Array(vec![member(0, Some("founder"))])),
            ("consensus_protocol", t("majority")),
        ]);
        d(row(
            "scores",
            "group:roster",
            "group-X",
            None,
            p,
            refs,
            &[0],
        ))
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
fn counted_receipt_split_carries_each_acts_own_head() {
    let ctx = SeatCtx {
        receipt_heads: vec![(rid(3), vec![rid(10)]), (rid(4), vec![rid(11), rid(12)])],
        ..Default::default()
    };
    let r = derived(
        row(
            "scores",
            "act:ack",
            "group-X",
            None,
            m(vec![]),
            &[("also:ack", 3), ("also:ack", 4)],
            &[0, 1],
        ),
        &ctx,
    );
    let rows = split_acks(&r);
    assert_eq!(rows[0].of(), Some(&rid(3)));
    assert_eq!(rows[0].head(), &[rid(10)]);
    assert_eq!(rows[1].of(), Some(&rid(4)));
    assert_eq!(rows[1].head(), &[rid(11), rid(12)]);
}

#[test]
fn rotation_is_presented_from_the_ctx() {
    let ctx = SeatCtx {
        rotation: Some((key(1), key(2))),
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
        d(row(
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
        d(row(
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
        d(row(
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
        )),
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
