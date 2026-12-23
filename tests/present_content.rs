//! Lane CONTENT: the content and audience views over hand-built `PRow`s.

use ciris_persist::federation::edition2::names::{Name, RowId};
use ciris_persist::present::audience::{self, AudCtx};
use ciris_persist::present::content::{self, ContentCtx};
use ciris_persist::present::k5::audience::{
    Audience, AudienceRow, History, Placed, Placement, Refusal, SeatAct,
};
use ciris_persist::present::k5::content::{ContentRow, Kind, SeatAt};
use ciris_persist::present::row::PVoice;
use ciris_persist::present::{Id, Key, PRow};
use ciris_verify_core::cde::Value;
use std::collections::{BTreeMap, BTreeSet};

const KEY: &str = "urn:ietf:params:oauth:ckt:sha-256:AAAA";

fn rid(n: u8) -> Id {
    RowId([n; 32])
}

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn payload(members: &[(&str, Value)]) -> Value {
    Value::Map(members.iter().map(|(k, v)| (t(k), v.clone())).collect())
}

fn voice(k: &str) -> PVoice {
    PVoice {
        statement_id: [0; 32],
        key: k.to_owned(),
        iss: k.to_owned(),
        iat: None,
        first_held_us: None,
    }
}

fn row(n: u8, row_type: &str, family: &str, sub: &str, members: &[(&str, Value)]) -> PRow {
    PRow {
        id: rid(n),
        signer: "a".into(),
        names: vec![],
        refs: vec![],
        row_type: row_type.into(),
        family: family.into(),
        sub: sub.into(),
        author: None,
        asserted_at_ms: 0,
        payload: Some(payload(members)),
        voices: vec![voice("a")],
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

fn refs(mut r: PRow, role: &str, ids: &[u8]) -> PRow {
    for i in ids {
        r.refs.push(Name {
            role: role.into(),
            row: rid(*i),
        });
        r.names.push(rid(*i));
    }
    r
}

fn set(v: &[&str]) -> BTreeSet<Key> {
    v.iter().map(|s| s.to_string()).collect()
}

fn room_of_head(h: &Id) -> Option<Id> {
    (*h == rid(2) || *h == rid(60)).then(|| rid(100))
}

fn seat_subject(t: &Id) -> Option<Key> {
    match t {
        x if *x == rid(61) => Some("a".into()),
        x if *x == rid(62) => Some("y".into()),
        _ => None,
    }
}

fn room_one(g: &str) -> Option<Id> {
    (g == "group-1").then(|| rid(100))
}

fn cctx<'a>(
    is_content: &'a dyn Fn(&str, Option<&str>, &str) -> bool,
    is_row: &'a dyn Fn(&Id) -> bool,
) -> ContentCtx<'a> {
    ContentCtx {
        is_content,
        room_of_group: &room_one,
        room_of_head: &room_of_head,
        is_content_row: is_row,
        seat_subject_of: &seat_subject,
        member: Box::leak(Box::new(set(&["a"]))),
        reader: Box::leak(Box::new(set(&["r"]))),
        seat: SeatAt::Admits,
        concludes: false,
        one_key_of_member: true,
    }
}

fn derived(mut r: PRow) -> PRow {
    let is_row = |i: &Id| *i == rid(50);
    let tb = table();
    let f = |a: &str, b: Option<&str>, c: &str| tb.is_room_content(a, b, c);
    let ctx = cctx(&f, &is_row);
    content::derive(&mut r, &ctx).unwrap();
    r
}

#[test]
fn roster_version_is_a_head_with_parents() {
    let r = refs(
        row(
            1,
            "statement",
            "group:roster",
            "group-1",
            &[("group", t("group-1"))],
        ),
        "head",
        &[2],
    );
    let r = derived(refs(r, "further_heads", &[3, 4]));
    assert_eq!(r.kind(), Kind::Head);
    assert_eq!(r.head(), Some(&rid(2)));
    assert_eq!(r.parents(), &[rid(2), rid(3), rid(4)]);
    assert_eq!(r.seat(), SeatAt::Admits);
    assert_eq!(croom(&r), Some(&rid(100)));
}

#[test]
fn counted_widening_is_a_head_authored_is_not() {
    let m = [
        ("dimension", t("membership:widening:v1")),
        ("group", t("group-1")),
    ];
    let r = derived(refs(
        row(1, "statement", "membership:.stage", KEY, &m),
        "head",
        &[2],
    ));
    assert_eq!(r.kind(), Kind::Head);
    assert_eq!(r.parents(), &[rid(2)]);
    let mut a = row(1, "statement", "membership:.stage", KEY, &m);
    a.author = Some("x".into());
    assert_eq!(derived(a).kind(), Kind::Other);
}

#[test]
fn removal_is_an_end_only_to_the_member_it_removes() {
    let m = |who: &str| {
        [
            ("dimension", t("membership:removal:v1")),
            ("group", t("group-1")),
            ("member", t(who)),
        ]
    };
    // the member is `a`
    let own = derived(refs(
        row(1, "statement", "membership:.stage", "a", &m("a")),
        "head",
        &[2],
    ));
    assert_eq!(own.kind(), Kind::End);
    assert!(own.parents().is_empty());
    // another member's removal is a roster change that names its head
    let other = derived(refs(
        row(2, "statement", "membership:.stage", "y", &m("y")),
        "head",
        &[2],
    ));
    assert_eq!(other.kind(), Kind::Head);
    assert_eq!(other.parents(), &[rid(2)]);
}

#[test]
fn resignation_is_an_end_only_to_the_member_who_signs_it() {
    let m = [("dimension", t("membership:resignation:v1"))];
    let mut own = row(1, "statement", "membership:.stage", "a", &m);
    own.author = Some("a".into());
    assert_eq!(derived(own).kind(), Kind::End);
    let mut other = row(2, "statement", "membership:.stage", "z", &m);
    other.signer = "z".into();
    other.author = Some("z".into());
    assert_eq!(derived(other).kind(), Kind::Other);
}

#[test]
fn counted_withdraws_ending_a_members_seat_is_an_end() {
    let w = |target: u8| {
        refs(
            row(1, "withdraws", "key:record", "a", &[]),
            "target",
            &[target],
        )
    };
    assert_eq!(derived(w(61)).kind(), Kind::End);
    // another member's seat: not this member's end
    assert_eq!(derived(w(62)).kind(), Kind::Other);
    // not a seat at all
    assert_eq!(derived(w(63)).kind(), Kind::Other);
}

#[test]
fn withdraws_arm_is_the_authored_arm_not_the_voice_count() {
    let mut authored = refs(row(1, "withdraws", "chat:.", "x", &[]), "target", &[50]);
    authored.author = Some("a".into());
    authored.voices.push(voice("b"));
    authored.voices.push(voice("c"));
    assert_eq!(derived(authored).kind(), Kind::Content);
    // the counted arm is no retraction, one voice or many
    assert_eq!(
        derived(refs(
            row(2, "withdraws", "chat:.", "x", &[]),
            "target",
            &[50]
        ))
        .kind(),
        Kind::Other
    );
}

#[test]
fn the_readers_row_naming_a_head_is_an_ack_with_that_heads_room() {
    let m = [
        ("dimension", t("chat:message:v1")),
        ("cohort_scope", t("community")),
    ];
    let mut ack = refs(row(1, "statement", "chat:.", "x", &m), "head", &[60]);
    ack.signer = "r".into();
    let ack = derived(ack);
    assert_eq!(ack.kind(), Kind::Ack);
    assert_eq!(croom(&ack), Some(&rid(100)));
    // a non-reader signing the same is content, not an Ack
    assert_eq!(
        derived(refs(row(2, "statement", "chat:.", "x", &m), "head", &[60])).kind(),
        Kind::Content
    );
    // the reader's row naming no head is no acknowledgement
    let mut nohead = row(3, "statement", "chat:.", "x", &m);
    nohead.signer = "r".into();
    assert_eq!(derived(nohead).kind(), Kind::Content);
    // a head whose room is unknown: no acknowledgement
    let mut far = refs(row(4, "statement", "chat:.", "x", &m), "head", &[77]);
    far.signer = "r".into();
    assert_eq!(derived(far).kind(), Kind::Content);
    // a structural act of the reader keeps its kind
    let mut end = refs(
        row(
            5,
            "statement",
            "membership:.stage",
            "a",
            &[
                ("dimension", t("membership:removal:v1")),
                ("member", t("a")),
            ],
        ),
        "head",
        &[2],
    );
    end.signer = "r".into();
    assert_eq!(derived(end).kind(), Kind::End);
}

#[test]
fn a_row_naming_no_room_has_none_and_rivals_are_an_error() {
    assert_eq!(
        croom(&derived(row(1, "statement", "chat:.", "x", &[]))),
        None
    );
}

// End to end through the crate: another member's removal must not end this member's content.
#[test]
fn answers_another_members_removal_does_not_end_this_members_content() {
    use ciris_persist::present::k5::content::{answers, Answer, Seat};
    let build = |member: &[&str]| {
        let mem: &'static BTreeSet<Key> = Box::leak(Box::new(set(member)));
        let is_row = |_: &Id| false;
        let mk = |mut r: PRow, seat: SeatAt| {
            let tb = table();
            let f = |a: &str, b: Option<&str>, c: &str| tb.is_room_content(a, b, c);
            let mut ctx = cctx(&f, &is_row);
            ctx.member = mem;
            ctx.seat = seat;
            content::derive(&mut r, &ctx).unwrap();
            r
        };
        let h1 = mk(
            row(
                2,
                "statement",
                "group:roster",
                "group-1",
                &[("group", t("group-1"))],
            ),
            SeatAt::Admits,
        );
        let mut rm = refs(
            row(
                3,
                "statement",
                "membership:.stage",
                "y",
                &[
                    ("dimension", t("membership:removal:v1")),
                    ("group", t("group-1")),
                    ("member", t("y")),
                ],
            ),
            "head",
            &[2],
        );
        rm.signer = "count".into();
        let rm = mk(rm, SeatAt::Sits);
        let m = refs(
            row(
                4,
                "statement",
                "chat:.",
                "x",
                &[
                    ("dimension", t("chat:message:v1")),
                    ("cohort_scope", t("community")),
                    ("community_id", t("group-1")),
                ],
            ),
            "head",
            &[3],
        );
        let m = mk(m, SeatAt::Sits);
        (h1, rm, m)
    };
    let past = |a: &Id, b: &Id| -> Result<bool, Id> {
        Ok((*a == rid(2) && (*b == rid(3) || *b == rid(4))) || (*a == rid(3) && *b == rid(4)))
    };
    let seat = Seat {
        member: &|k: &Key| k == "a",
        counted: &|k: &Key| k == "count",
    };
    // member a: Y's removal is a roster version; a's message after it counts and is in force
    let (h1, rm, m) = build(&["a"]);
    let got = answers(&[&h1, &rm, &m], &seat, &past);
    match got.get(&rid(4)) {
        Some(Answer::Judged(j)) => assert!(j.counted && j.in_force, "{j:?}"),
        other => panic!("{other:?}"),
    }
    // had the removal been presented as the member's End (the old reading), the message names a head at which the member is out
    let (_, rm_end, m2) = build(&["y", "a"]);
    assert_eq!(rm_end.kind(), Kind::End);
    let h1b = build(&["y", "a"]).0;
    let got = answers(&[&h1b, &rm_end, &m2], &seat, &past);
    match got.get(&rid(4)) {
        Some(Answer::Judged(j)) => assert!(!j.counted, "{j:?}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn keeps_row_is_tips_extending_its_one_end() {
    let r = row(
        1,
        "statement",
        "membership:.stage",
        KEY,
        &[("dimension", t("membership:keeps:v1"))],
    );
    let r = refs(refs(r, "trusted_through", &[7, 8]), "also:cites", &[9]);
    let r = derived(r);
    assert_eq!(r.kind(), Kind::Tips);
    assert_eq!(r.tips(), &[rid(7), rid(8)]);
    assert_eq!(r.extends(), Some(&rid(9)));
    let two = refs(
        refs(
            row(
                2,
                "statement",
                "membership:.stage",
                KEY,
                &[("dimension", t("membership:keeps:v1"))],
            ),
            "also:cites",
            &[9, 10],
        ),
        "head",
        &[1],
    );
    assert_eq!(derived(two).extends(), None);
}

#[test]
fn occurrence_revocation_is_a_key_end_removing_the_occurrence_key() {
    let m = [("occurrence_key_id", t("k-occ"))];
    let mut ctx_row = row(
        1,
        "statement",
        "identity:occurrence_revocation",
        "k-occ",
        &m,
    );
    let is_row = |_: &Id| false;
    let mut ctx = cctx(&|_, _, _| false, &is_row);
    ctx.concludes = true;
    content::derive(&mut ctx_row, &ctx).unwrap();
    assert_eq!(ctx_row.kind(), Kind::KeyEnd);
    assert_eq!(ctx_row.removes(), Some(&"k-occ".to_string()));
    assert!(ctx_row.concludes());
}

#[test]
fn key_revocation_by_the_key_itself() {
    let mut r = row(1, "statement", "key:revocation", "a", &[]);
    r = refs(r, "trusted_through", &[5]);
    let r = derived(r);
    assert_eq!(r.kind(), Kind::KeyEnd);
    assert_eq!(r.removes(), Some(&"a".to_string()));
    assert_eq!(r.tips(), &[rid(5)]);
    // signed by another key: not the key's own revocation
    assert_eq!(
        derived(row(2, "statement", "key:revocation", "b", &[])).kind(),
        Kind::Other
    );
    // not one key of the member (the caller says so): no key removal
    let mut one = row(3, "statement", "key:revocation", "a", &[]);
    let is_row = |_: &Id| false;
    let mut ctx = cctx(&|_, _, _| false, &is_row);
    ctx.one_key_of_member = false;
    content::derive(&mut one, &ctx).unwrap();
    assert_eq!(one.kind(), Kind::Other);
}

#[test]
fn content_row_chains_prev_then_further_prev() {
    let m = [
        ("dimension", t("chat:message:v1")),
        ("cohort_scope", t("community")),
        ("community_id", t("group-1")),
    ];
    let r = row(1, "statement", "chat:.", "x", &m);
    let r = refs(
        refs(refs(r, "head", &[2]), "further_prev", &[4, 5]),
        "prev",
        &[3],
    );
    let r = derived(r);
    assert_eq!(r.kind(), Kind::Content);
    assert_eq!(r.head(), Some(&rid(2)));
    assert_eq!(r.prev(), &[rid(3), rid(4), rid(5)]);
    assert_eq!(croom(&r), Some(&rid(100)));
    assert!(r.parents().is_empty());
}

#[test]
fn content_is_room_content_only_at_a_room_placement() {
    let m = |s: &str| [("dimension", t("chat:message:v1")), ("cohort_scope", t(s))];
    assert_eq!(
        derived(row(1, "statement", "chat:.", "x", &m("family"))).kind(),
        Kind::Content
    );
    assert_eq!(
        derived(row(2, "statement", "chat:.", "x", &m("self"))).kind(),
        Kind::Other
    );
    // a chat leaf outside message and reaction
    let w = [
        ("dimension", t("chat:welcome:v1")),
        ("cohort_scope", t("community")),
    ];
    assert_eq!(
        derived(row(3, "statement", "chat:.", "x", &w)).kind(),
        Kind::Other
    );
}

#[test]
fn which_family_is_content_is_the_callers_table_not_a_list_here() {
    let none = |_: &str, _: Option<&str>, _: &str| false;
    let some = |f: &str, _: Option<&str>, _: &str| f == "novel:.";
    let is_row = |_: &Id| false;
    let mut a = row(1, "statement", "novel:.", "x", &[]);
    content::derive(&mut a, &cctx(&none, &is_row)).unwrap();
    assert_eq!(a.kind(), Kind::Other);
    let mut b = row(1, "statement", "novel:.", "x", &[]);
    content::derive(&mut b, &cctx(&some, &is_row)).unwrap();
    assert_eq!(b.kind(), Kind::Content);
}

#[test]
fn recants_of_a_content_row_retracts_its_target() {
    let r = refs(row(1, "recants", "chat:.", "x", &[]), "target", &[50]);
    let r = derived(r);
    assert_eq!(r.kind(), Kind::Content);
    assert_eq!(r.retracts(), Some(&rid(50)));
    // of a row that is not content
    let o = derived(refs(row(2, "recants", "chat:.", "x", &[]), "target", &[51]));
    assert_eq!(o.kind(), Kind::Other);
    assert_eq!(o.retracts(), None);
}

#[test]
fn single_statement_withdraws_retracts_counted_one_does_not() {
    let mut w = refs(row(1, "withdraws", "chat:.", "x", &[]), "target", &[50]);
    w.author = Some("a".into());
    let w = derived(w);
    assert_eq!(w.kind(), Kind::Content);
    assert_eq!(w.retracts(), Some(&rid(50)));
    let mut counted = refs(row(2, "withdraws", "chat:.", "x", &[]), "target", &[50]);
    counted.voices.push(voice("b"));
    assert_eq!(derived(counted).kind(), Kind::Other);
}

#[test]
fn supersedes_of_a_content_row_is_content_retracting_nothing() {
    let r = derived(refs(
        row(1, "supersedes", "chat:.", "x", &[]),
        "target",
        &[50],
    ));
    assert_eq!(r.kind(), Kind::Content);
    assert_eq!(r.retracts(), None);
}

#[test]
fn room_resolves_through_the_caller_and_a_group_id_it_cannot_resolve_is_none() {
    let by_family = row(
        1,
        "statement",
        "chat:.",
        "x",
        &[
            ("family_id", t("group-1")),
            ("dimension", t("chat:message:v1")),
            ("cohort_scope", t("family")),
        ],
    );
    assert_eq!(croom(&derived(by_family)), Some(&rid(100)));
    let by_group = row(
        2,
        "statement",
        "membership:.stage",
        KEY,
        &[
            ("group", t("group-1")),
            ("dimension", t("membership:widening:v1")),
        ],
    );
    assert_eq!(croom(&derived(by_group)), Some(&rid(100)));
    let unresolved = row(
        3,
        "statement",
        "chat:.",
        "x",
        &[("community_id", t("group-9"))],
    );
    let mut unresolved = unresolved;
    let is_row = |_: &Id| false;
    assert_eq!(
        content::derive(&mut unresolved, &cctx(&|_, _, _| true, &is_row)),
        Err(content::ContentError::RoomUnresolved("group-9".into()))
    );
    assert_eq!(
        croom(&derived(row(4, "statement", "chat:.", "x", &[]))),
        None
    );
}

// ---------------------------------------------------------------- audience

fn actx<'a>() -> AudCtx<'a> {
    AudCtx {
        room_of_group: &room_one,
        placed_scope: None,
        concluded: true,
        evidence: None,
        stream: None,
    }
}

fn aud(mut r: PRow) -> PRow {
    audience::derive(&mut r, &actx()).unwrap();
    r
}

#[test]
fn family_is_the_registry_pattern() {
    let f = |id: &str| aud(row(1, "statement", id, "x", &[])).aud.family;
    assert_eq!(f("chat:."), "chat:*");
    assert_eq!(f("accord:lifecycle:.kind"), "accord:lifecycle:{kind}");
    assert_eq!(
        f("ownership:.relation:.target_kind:.version"),
        "ownership:{relation}:{target_kind}:{version}"
    );
    assert_eq!(f("device:label"), "device:label");
    let r = aud(row(1, "statement", "chat:.", "x", &[]));
    assert_eq!(AudienceRow::family(&r), "chat:*");
}

#[test]
fn scope_is_cohort_scope_addressed_or_the_placing_rows() {
    let s = |r: PRow| AudienceRow::scope(&aud(r)).to_owned();
    assert_eq!(
        s(row(
            1,
            "statement",
            "chat:.",
            "x",
            &[("cohort_scope", t("community"))]
        )),
        "community"
    );
    assert_eq!(
        s(row(
            2,
            "statement",
            "census:member:share",
            "x",
            &[("for_key_id", t("d"))]
        )),
        "addressed"
    );
    // a stated cohort_scope wins over an addressee
    assert_eq!(
        s(row(
            3,
            "statement",
            "chat:.",
            "x",
            &[("cohort_scope", t("self")), ("for_key_id", t("d"))]
        )),
        "self"
    );
    assert_eq!(s(row(4, "statement", "chat:.", "x", &[])), "");
    let mut placed = row(5, "statement", "custody:.kind", "x", &[]);
    let ctx = AudCtx {
        placed_scope: Some("community"),
        ..actx()
    };
    audience::derive(&mut placed, &ctx).unwrap();
    assert_eq!(AudienceRow::scope(&placed), "community");
}

#[test]
fn named_is_sub_when_a_key_subjects_and_the_addressee() {
    let m = [
        ("subject_key_ids", Value::Array(vec![t("s1"), t("s2")])),
        ("for_key_id", t("d")),
    ];
    let r = aud(row(1, "statement", "chat:.", KEY, &m));
    assert_eq!(
        AudienceRow::named(&r),
        &[KEY.to_string(), "s1".into(), "s2".into(), "d".into()]
    );
    // a sub that is no key (a group id, a lineage name) is not named
    let g = aud(row(2, "statement", "chat:.", "group-1", &[]));
    assert!(AudienceRow::named(&g).is_empty());
}

#[test]
fn seat_act_obj_and_to_on_a_widening_and_a_removal() {
    let w = aud(row(
        1,
        "statement",
        "membership:.stage",
        KEY,
        &[
            ("dimension", t("membership:widening:v1")),
            ("group", t("group-1")),
            ("member", t("m1")),
        ],
    ));
    assert_eq!(w.seat_act(), Some(SeatAct::Offer));
    assert_eq!(w.obj(), Some(&rid(100)));
    assert_eq!(AudienceRow::to(&w), &["m1".to_string()]);
    assert_eq!(AudienceRow::room(&w), Some(&rid(100)));
    let x = aud(row(
        2,
        "statement",
        "membership:.stage",
        KEY,
        &[
            ("dimension", t("membership:removal:v1")),
            ("group", t("group-1")),
            ("member", t("m2")),
        ],
    ));
    assert_eq!(x.seat_act(), Some(SeatAct::Unseat));
    let c = aud(row(
        3,
        "statement",
        "chat:.",
        "x",
        &[("group", t("group-1")), ("member", t("m1"))],
    ));
    assert_eq!(c.seat_act(), None);
    assert_eq!(c.obj(), None);
    assert!(AudienceRow::to(&c).is_empty());
}

#[test]
fn history_on_join_decodes_and_an_unknown_word_is_absent() {
    let h = |w: &str| {
        aud(row(
            1,
            "statement",
            "chat:.",
            "x",
            &[("history_on_join", t(w))],
        ))
        .history_on_join()
    };
    assert_eq!(h("full"), Some(History::Full));
    assert_eq!(h("from_join"), Some(History::FromJoin));
    assert_eq!(h("everything"), None);
    assert_eq!(
        aud(row(2, "statement", "chat:.", "x", &[])).history_on_join(),
        None
    );
}

#[test]
fn follows_inputs_cites_purpose_evidence_and_stream() {
    let r = refs(
        row(
            1,
            "statement",
            "duty:.kind",
            "x",
            &[("delegation_purpose", t("moderate"))],
        ),
        "also:cites",
        &[7, 8],
    );
    let mut r = r;
    let ctx = AudCtx {
        evidence: Some(rid(20)),
        stream: Some(rid(21)),
        ..actx()
    };
    audience::derive(&mut r, &ctx).unwrap();
    assert_eq!(AudienceRow::cites(&r), &[rid(7), rid(8)]);
    assert_eq!(r.purpose(), Some("moderate"));
    assert_eq!(r.evidence(), Some(&rid(20)));
    assert_eq!(r.stream(), Some(&rid(21)));
    assert!(r.concluded());
    // a row with no cites under another role reads none
    let h = aud(refs(
        row(2, "statement", "duty:.kind", "x", &[]),
        "head",
        &[7],
    ));
    assert!(AudienceRow::cites(&h).is_empty());
    assert_eq!(AudienceRow::names(&h), &[rid(7)]);
}

// The crate's fixture `tests/fixtures/audience.json`: roster r1 = {a, b, c}, a's person keys = {a, a2}.
fn world() -> (BTreeMap<Id, BTreeSet<Key>>, BTreeMap<Key, BTreeSet<Key>>) {
    let set = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<BTreeSet<Key>>();
    (
        BTreeMap::from([(rid(100), set(&["a", "b", "c"]))]),
        BTreeMap::from([("a".to_string(), set(&["a", "a2"]))]),
    )
}

fn place(r: &PRow) -> Placed<Id, Key> {
    let (rosters, keys) = world();
    let roster = |room: &Id| rosters.get(room).cloned().unwrap_or_default();
    let voice = |k: &Key| keys.contains_key(k).then(|| k.clone());
    let pk = |p: &Key| keys.get(p).cloned().unwrap_or_default();
    let persons = audience::persons(&voice, &pk);
    let history = |_: &Id| None;
    let at_head = |room: &Id, _: &Id| Ok(rosters.get(room).cloned().unwrap_or_default());
    let joins = audience::joins(&history, &at_head);
    audience::place_row(r, &roster, &persons, &joins)
}

fn keys(v: &[&str]) -> Audience<Key> {
    Audience::Keys(v.iter().map(|s| s.to_string()).collect())
}

// fixture case default_room: chat:general at the community names b; the roster.
#[test]
fn place_a_chat_row_at_the_community_is_the_room() {
    let m = [
        ("cohort_scope", t("community")),
        ("community_id", t("group-1")),
        ("subject_key_ids", Value::Array(vec![t("b")])),
    ];
    let r = aud(row(1, "statement", "chat:.", "x", &m));
    assert_eq!(
        place(&r),
        Placed::Placed(Placement::TargetedRoom, keys(&["a", "b", "c"]))
    );
}

// fixture case pinned_self: device:label at self is the signer's own keys; at the community it is refused.
#[test]
fn place_a_pinned_self_family_is_the_signers_keys() {
    let r = aud(row(
        1,
        "statement",
        "device:label",
        "x",
        &[("cohort_scope", t("self"))],
    ));
    assert_eq!(
        place(&r),
        Placed::Placed(Placement::SelfCollective, keys(&["a", "a2"]))
    );
    let t2 = aud(row(
        2,
        "statement",
        "device:label",
        "x",
        &[
            ("cohort_scope", t("community")),
            ("community_id", t("group-1")),
        ],
    ));
    assert_eq!(place(&t2), Placed::Refused(Refusal::PlacementNotAllowed));
}

// fixture case pinned_commons: holon:claim at the federation is everyone.
#[test]
fn place_a_pinned_commons_family_is_everyone() {
    let r = aud(row(
        1,
        "statement",
        "holon:claim",
        "x",
        &[("cohort_scope", t("federation"))],
    ));
    assert_eq!(
        place(&r),
        Placed::Placed(Placement::Commons, Audience::Everyone)
    );
}

// fixture case pinned_addressed: census:member:share addressed to d.
#[test]
fn place_an_addressed_family_is_the_signer_and_the_addressee() {
    let r = aud(row(
        1,
        "statement",
        "census:member:share",
        "x",
        &[("for_key_id", t("d"))],
    ));
    assert_eq!(
        place(&r),
        Placed::Placed(Placement::Addressed, keys(&["a", "d"]))
    );
}

#[test]
fn place_a_targeted_row_with_no_room_is_refused_and_unknown_scope_too() {
    let r = aud(row(
        1,
        "statement",
        "chat:.",
        "x",
        &[("cohort_scope", t("community"))],
    ));
    assert_eq!(place(&r), Placed::Refused(Refusal::NoRoom));
    // CC 2.1 at pre12 / CC 2.6.1.11: a row that states NO `cohort_scope` and
    // is no key record, seat binding or accord row is refused
    // `edition2_payload_invalid` / `cohort_scope` (Kernel 0.6.12 `placement_of`): no scope is
    // defaulted. A scope that is stated and is none of the seven is unknown.
    let n = aud(row(2, "statement", "chat:.", "x", &[]));
    assert_eq!(
        place(&n),
        Placed::Refused(Refusal::PayloadInvalid("cohort_scope"))
    );
    // Kernel 0.6.12 gives the registered token directly: `edition2_payload_invalid`,
    // the member at fault as its detail; persist maps nothing.
    let Placed::Refused(refusal) = place(&n) else {
        panic!("refused")
    };
    assert_eq!(refusal.as_str(), "edition2_payload_invalid");
    assert_eq!(refusal.detail(), Some("cohort_scope"));
    let u = aud(row(
        3,
        "statement",
        "chat:.",
        "x",
        &[("cohort_scope", t("galaxy"))],
    ));
    assert_eq!(place(&u), Placed::Refused(Refusal::ScopeUnknown));
}

fn croom(r: &PRow) -> Option<&Id> {
    ContentRow::room(r)
}

const MODEL: &str = include_str!("fixtures/family_model_bd4337d.json");

fn table() -> content::RoomContentTable {
    content::room_content_table(MODEL).unwrap()
}

#[test]
fn the_real_family_model_cells() {
    let t = table();
    assert_eq!(t.is_content("group:roster", None), Some(false));
    assert_eq!(t.is_content("file:{version}", Some("file:v1")), Some(true));
    assert_eq!(t.is_content("nosuch:*", None), None);
    // a map-by-selector cell, both ways
    assert_eq!(t.is_content("chat:*", Some("chat:message:v1")), Some(true));
    assert_eq!(t.is_content("chat:*", Some("chat:welcome:v1")), Some(false));
    assert_eq!(t.is_content("chat:*", None), None);
    // the placement rides on top
    assert!(t.is_room_content("chat:.", Some("chat:reaction:v1"), "community"));
    assert!(!t.is_room_content("chat:.", Some("chat:reaction:v1"), "self"));
}

#[test]
fn a_selector_form_it_does_not_know_answers_none() {
    let j = r#"{"rows":[{"family":"x:*","room_content":{"value":{"act=own":true}}}]}"#;
    let t = content::room_content_table(j).unwrap();
    assert_eq!(t.is_content("x:*", Some("x:a:v1")), None);
    assert!(content::room_content_table("{}").is_err());
}

fn with_world<T>(
    f: impl FnOnce(
        audience::Roster<'_>,
        &ciris_persist::present::k5::audience::PersonsOf<'_, Key>,
        &ciris_persist::present::k5::audience::Joins<'_, Id, Key>,
    ) -> T,
) -> T {
    let (rosters, keys) = world();
    let roster = |room: &Id| rosters.get(room).cloned().unwrap_or_default();
    let voice = |k: &Key| keys.contains_key(k).then(|| k.clone());
    let pk = |p: &Key| keys.get(p).cloned().unwrap_or_default();
    let persons = audience::persons(&voice, &pk);
    let history = |_: &Id| None;
    let at_head = |room: &Id, _: &Id| Ok(rosters.get(room).cloned().unwrap_or_default());
    let joins = audience::joins(&history, &at_head);
    f(&roster, &persons, &joins)
}

const OWNER: &str = "ownership:.relation:.target_kind:.version";

// Crate fixture `owner_binding_placed_at_self` (tests/fixtures/audience.json,
// 0.5.1): an ownership row naming `k`, scope self, signer `a`: placed at the
// signer's own keys and the key it names. `audiences` no longer refuses it.
#[test]
fn owner_binding_is_placed_at_its_stated_scope_by_the_crates_own_audiences() {
    let r = aud(row(
        1,
        "statement",
        OWNER,
        "x",
        &[
            ("cohort_scope", t("self")),
            ("subject_key_ids", Value::Array(vec![t("k")])),
        ],
    ));
    let got =
        with_world(|ro, pe, jo| ciris_persist::present::k5::audience::audiences(&[&r], ro, pe, jo));
    assert_eq!(
        got.get(&rid(1)),
        Some(&Placed::Placed(
            Placement::SelfCollective,
            keys(&["a", "a2", "k"])
        ))
    );
}

#[test]
fn scope_order_cohort_scope_then_addressed_then_the_follows_rule() {
    // a key-grant-shaped row carrying both: cohort_scope wins
    let both = aud(row(
        1,
        "statement",
        "key_grant:.axis",
        "x",
        &[("cohort_scope", t("family")), ("for_key_id", t("d"))],
    ));
    assert_eq!(AudienceRow::scope(&both), "family");
    // a follows family with no cohort_scope takes the followed row's scope
    let mut f = row(2, "statement", "custody:.kind", "x", &[]);
    audience::derive(
        &mut f,
        &AudCtx {
            placed_scope: Some("community"),
            ..actx()
        },
    )
    .unwrap();
    assert_eq!(AudienceRow::scope(&f), "community");
    // any other family: not decided, never defaulted
    let mut g = row(3, "statement", "chat:.", "x", &[]);
    audience::derive(
        &mut g,
        &AudCtx {
            placed_scope: Some("community"),
            ..actx()
        },
    )
    .unwrap();
    assert_eq!(AudienceRow::scope(&g), "");
}
