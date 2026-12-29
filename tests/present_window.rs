//! Lane WINDOW: window kinds off hand-built rows, and the pinned tables
//! decoded into the crate's values.

use ciris_persist::federation::edition2::names::{Name, RowId};
use ciris_persist::present::k5::seat::{Policy, SeatRow};
use ciris_persist::present::k5::window::{Active, WinKind, WindowRow};
use ciris_persist::present::tables::{
    acts_rows, law_cells, policy_rows, policy_table, protocol_rows, window_spec, SpecError,
};
use ciris_persist::present::window::{derive, WinCtx};
use ciris_persist::present::PRow;
use ciris_verify_core::cde::Value;

const KEY: &str = "urn:ietf:params:oauth:ckt:sha-256:IiG-eTvirkDbYiqa-tuv3MxShjEDJen7FQMkiItujzQ";

fn rid(n: u8) -> RowId {
    RowId([n; 32])
}

fn row(dim: Option<&str>, sub: &str, refs: Vec<Name>, at: i64) -> PRow {
    let payload = dim.map(|d| {
        Value::Map(vec![(
            Value::Text("dimension".into()),
            Value::Text(d.into()),
        )])
    });
    PRow {
        id: rid(1),
        signer: KEY.into(),
        names: refs.iter().map(|n| n.row).collect(),
        refs,
        row_type: "scores".into(),
        family: String::new(),
        sub: sub.into(),
        author: None,
        asserted_at_ms: at,
        payload,
        voices: vec![],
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

fn name(role: &str, n: u8) -> Name {
    Name {
        role: role.into(),
        row: rid(n),
    }
}

fn derived(dim: Option<&str>, refs: Vec<Name>, at: i64, ctx: WinCtx) -> PRow {
    let mut r = row(dim, KEY, refs, at);
    derive(&mut r, &ctx);
    r
}

#[test]
fn objection_assent_and_raised_answer_with_the_state_leaf() {
    for s in ["assent", "raised"] {
        let r = derived(
            Some(&format!("objection:{s}:v1")),
            vec![],
            5,
            WinCtx::default(),
        );
        assert_eq!(r.win_kind(), Some(WinKind::Answer));
        assert_eq!(r.says().map(String::as_str), Some(s));
        // The instant of every row: a row presented without one reads as a
        // sign of life and stops a one-day removal.
        assert_eq!(r.at(), Some(5));
    }
}

/// The instant of every row, not only a receipt's or a landing's.
#[test]
fn every_row_states_its_instant() {
    let at = 7;
    for dim in [
        Some("objection:assent:v1"),
        Some("ballot:moderator:v1"),
        Some("window:held:v1"),
        None,
    ] {
        let r = derived(dim, vec![], at, WinCtx::default());
        assert_eq!(r.at(), Some(at), "{dim:?}");
    }
}

#[test]
fn other_objection_states_are_no_window_row() {
    let r = derived(Some("objection:dismissed:v1"), vec![], 5, WinCtx::default());
    assert_eq!(r.win_kind(), None);
    assert_eq!(r.says(), None);
}

#[test]
fn a_moderator_ballot_is_an_answer_with_no_word() {
    let r = derived(Some("ballot:moderator:v1"), vec![], 5, WinCtx::default());
    assert_eq!(r.win_kind(), Some(WinKind::Answer));
    assert_eq!(r.says(), None);
}

#[test]
fn the_moderator_acceptance_is_not_a_window_row() {
    let r = derived(
        Some("ballot:moderator_acceptance:v1"),
        vec![],
        5,
        WinCtx::default(),
    );
    assert_eq!(r.win_kind(), None);
}

fn with_choice(c: Option<&str>) -> PRow {
    let mut m = vec![(
        Value::Text("dimension".into()),
        Value::Text("ballot:moderation_action:v1".into()),
    )];
    if let Some(c) = c {
        m.push((Value::Text("choice".into()), Value::Text(c.into())));
    }
    let mut r = row(None, KEY, vec![], 5);
    r.payload = Some(Value::Map(m));
    derive(&mut r, &WinCtx::default());
    r
}

#[test]
fn a_moderation_action_ballot_says_its_choice() {
    for c in ["for", "against"] {
        let r = with_choice(Some(c));
        assert_eq!(r.win_kind(), Some(WinKind::Answer));
        assert_eq!(r.says().map(String::as_str), Some(c));
    }
    for c in [None, Some("abstain")] {
        let r = with_choice(c);
        assert_eq!(r.win_kind(), Some(WinKind::Answer));
        assert_eq!(r.says(), None);
    }
}

#[test]
fn held_is_a_receipt_at_its_own_instant() {
    let r = derived(
        Some("window:held:v1"),
        vec![name("target", 9)],
        1234,
        WinCtx::default(),
    );
    assert_eq!(r.win_kind(), Some(WinKind::Receipt));
    assert_eq!(r.at(), Some(1234));
    assert_eq!(r.receipt(), None);
}

#[test]
fn landed_names_its_receipt_and_states_landed() {
    let refs = vec![name("target", 9), name("prev", 7), name("also:cites", 3)];
    let r = derived(Some("window:landed:v1"), refs, 99, WinCtx::default());
    assert_eq!(r.win_kind(), Some(WinKind::Landing));
    assert_eq!(r.says().map(String::as_str), Some("landed"));
    assert_eq!(r.receipt(), Some(&rid(7)));
    assert_eq!(r.at(), Some(99));
}

#[test]
fn refused_is_a_landing_stating_refused() {
    let r = derived(
        Some("window:refused:v1"),
        vec![name("prev", 7)],
        99,
        WinCtx::default(),
    );
    assert_eq!(r.win_kind(), Some(WinKind::Landing));
    assert_eq!(r.says().map(String::as_str), Some("refused"));
    assert_eq!(r.receipt(), Some(&rid(7)));
}

#[test]
fn a_landing_with_two_prevs_names_no_receipt() {
    let r = derived(
        Some("window:landed:v1"),
        vec![name("prev", 7), name("prev", 8)],
        99,
        WinCtx::default(),
    );
    assert_eq!(r.receipt(), None);
}

#[test]
fn an_opener_takes_its_window_from_the_caller_and_its_key_target_from_sub() {
    let ctx = WinCtx {
        window: Some("default_standing".into()),
    };
    let mut r = row(Some("membership:removal:v1"), KEY, vec![], 5);
    derive(&mut r, &ctx);
    assert_eq!(r.win_kind(), Some(WinKind::Open));
    assert_eq!(r.window().map(String::as_str), Some("default_standing"));
    assert_eq!(WindowRow::target_key(&r).map(String::as_str), Some(KEY));
    // a sub that is not a key gives no target key
    let mut r = row(Some("membership:widening:v1"), "a group id", vec![], 5);
    derive(&mut r, &ctx);
    assert_eq!(r.win_kind(), Some(WinKind::Open));
    assert_eq!(WindowRow::target_key(&r), None);
}

#[test]
fn a_row_the_caller_gives_no_window_and_no_family_is_no_window_row() {
    let r = derived(Some("membership:widening:v1"), vec![], 5, WinCtx::default());
    assert_eq!(r.win_kind(), None);
    assert_eq!(r.window(), None);
    let r = derived(None, vec![], 5, WinCtx::default());
    assert_eq!(r.win_kind(), None);
}

#[test]
fn a_window_family_is_never_an_opener() {
    let ctx = WinCtx {
        window: Some("x".into()),
    };
    let r = derived(Some("window:held:v1"), vec![], 5, ctx);
    assert_eq!(r.win_kind(), Some(WinKind::Receipt));
    assert_eq!(r.window(), None);
}

// ---- the pinned tables --------------------------------------------------------------------------------------------

const POLICY: &str = include_str!("../src/federation/namespace/governance_policy.json");

#[test]
fn the_protocols_and_table_decode_from_the_vendored_file() {
    let t = policy_table(POLICY).expect("table");
    assert_eq!(t.min_count.get("community"), Some(&2));
    assert_eq!(t.min_count.get("self"), Some(&1));
    assert_eq!(t.window_classes.get("content_24h"), Some(&86400));
    let p = protocol_rows(POLICY).expect("protocols");
    assert!(p
        .iter()
        .any(|k| k.kind == "founder_only" && k.rule == "role_at:founder:1"));
}

/// A row as a current-pin table writes it, hand-written to test the DECODER
/// only; it says nothing about what the vendored pin holds.
const FULL_ROW: &str = r#"{"families":[{"family":"f","cc_ref":"1","kind":"two_path",
"standing_set":"s","base":"standing","enact":{"num":2,"den":3},"cancel":null,"floor":"words",
"enact_rule":{"kind":"fraction","num":2,"den":3},"cancel_rule":{"kind":"none"},
"floor_rule":{"kind":"voices","count":2,"roles":["a","b"]},
"counted":{"count_set":{"value":"member","cc_ref":"CC 1"},"voice":{"value":"person"},
"counted_at":{"value":"named"},"voices":{"value":"objection"},"target_silent":{"value":"no"},
"changes_set":{"value":"no"},"target_voice":{"value":"no"}},
"cancel_over":"base","at_window":"w","concluder":"member","opener":"member","opener_says":"approve",
"outcome_words":["landed","refused"],"answer_words":"unstated","default_at_close":"refused",
"landed_means":"l","refused_means":"r","comparison":{"enact":"more_than","cancel":"at_least","floor":"at_least"},
"window_secs":86400,"window_class":"content_24h","irreversible":false,"reverse_path":true,
"corridor":"community","model":["m"],"status":"default","note":"n"}]}"#;

#[test]
fn a_row_decodes_unchanged_and_a_missing_cell_is_refused_not_defaulted() {
    let rows = policy_rows(FULL_ROW).expect("decodes");
    assert_eq!(rows.len(), 1);
    let r = &rows[0];
    assert_eq!(r.family, "f");
    assert_eq!(r.counted.count_set.cc_ref.as_deref(), Some("CC 1"));
    assert_eq!(r.counted.voice.cc_ref, None);
    assert_eq!(r.floor_rule.roles, vec!["a".to_string(), "b".to_string()]);
    assert_eq!(r.stated_census, None);
    assert_eq!(r.window_secs, 86400);
    let cut = FULL_ROW.replace("\"concluder\":\"member\",", "");
    let e = policy_rows(&cut).unwrap_err();
    assert_eq!(
        (e.row.as_str(), e.cell.as_str(), e.why.as_str()),
        ("f", "concluder", "absent")
    );
}

#[test]
fn the_acts_table_reads_its_six_columns_by_header() {
    let tsv = "act\tscope\tcommunity_kind\tpolicy\tchoice\tcc_ref\tfamilies\n\
               admit\tmember\tcommunity\tcosigned_act|community_invite\trow\t4.5.4\tx\n\n";
    let rows = acts_rows(tsv).expect("rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].policy, "cosigned_act|community_invite");
    assert_eq!(rows[0].cc_ref, "4.5.4");
    assert!(acts_rows("act\tscope\n").is_err());
    assert!(acts_rows("act\tscope\tcommunity_kind\tpolicy\tchoice\tcc_ref\na\tb\n").is_err());
}

/// ADOPTING.md, policy pin 85750784: exactly eight rows give a table;
/// `accord_halt` is refused on its `local` concluder. Printed, never adjusted:
/// the vendored file may be an older pin.
#[test]
fn policy_pin_85750784_gives_exactly_these_eight_tables() {
    let rows = match policy_rows(POLICY) {
        Ok(r) => r,
        Err(e) => {
            panic!("the vendored governance_policy.json does not decode as the pin's rows: {e:?}")
        }
    };
    let table = policy_table(POLICY).expect("table");
    let (mut gave, mut refused) = (Vec::new(), Vec::new());
    for r in &rows {
        // The arguments the crate's own `policy_spec` fixture asks each row with.
        let (active, seat) = match r.family.as_str() {
            "default_content"
            | "default_standing"
            | "default_irreversible"
            | "moderation_action" => (Some(Active::WithinK), None),
            "self_roster_add" | "self_roster_evict" => (None, Some("self")),
            _ => (None, None),
        };
        match window_spec(r, &table, active, seat) {
            Ok(_) => gave.push(r.family.clone()),
            Err(SpecError::Policy(why)) => refused.push((r.family.clone(), why)),
        }
    }
    eprintln!("gave a table: {gave:?}");
    for (f, w) in &refused {
        eprintln!("refused {f}: {w:?}");
    }
    assert_eq!(
        gave,
        [
            "default_content",
            "default_standing",
            "default_irreversible",
            "community_invite",
            "self_roster_add",
            "self_roster_evict",
            "moderation_action",
            "moderation_overturn"
        ]
    );
    let halt = refused
        .iter()
        .find(|(f, _)| f == "accord_halt")
        .expect("accord_halt refused");
    assert!(halt.1.iter().any(|p| p.why.word() == "local"));
}

const ACTS: &str = include_str!("../src/federation/namespace/governance_policy_acts.tsv");

/// The real acts, policy and protocol tables give the seat law; the facts are
/// the ones the crate's own `law_tables` fixture states for its vendored tables.
#[test]
fn the_vendored_tables_give_the_seat_law() {
    let acts = acts_rows(ACTS).expect("acts decode");
    assert_eq!(acts.len(), 57);
    let fams = policy_rows(POLICY).expect("policy decodes");
    let protos = protocol_rows(POLICY).expect("protocols decode");
    let law = match law_cells(&acts, &fams, &protos) {
        Ok(l) => l,
        Err(r) => panic!("law_from_tables refused: {r:?}"),
    };
    // The expected row is read from the crate's own fixture (vendored at the
    // pinned tag), so it follows the crate (0.5.4: every two-thirds is strict).
    let fx: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/kernel/seat.json")).expect("fixture");
    let row = fx["law"]["policy"]["default_content"]
        .as_array()
        .expect("a policy row");
    let (n, d) = (row[1].as_u64().unwrap(), row[2].as_u64().unwrap());
    let want = match row[0].as_str().unwrap() {
        "strict" => Policy::Strict(n, d),
        "atleast" => Policy::AtLeast(n, d),
        other => panic!("a policy word this test does not read: {other}"),
    };
    assert_eq!(law.policy.get("default_content"), Some(&want));
    assert_eq!(law.policy.get("moderation_overturn"), Some(&Policy::Lift));
    assert_eq!(law.policy.get("accord_halt"), Some(&Policy::Strict(1, 2)));
    assert_eq!(
        law.policy.get("moderation_action"),
        Some(&Policy::NotACount)
    );
    assert_eq!(law.removal_floor, 2);
    // 57 at v1.0-rc24: an agent in a family, the `keeps` row, one duty seat's end.
    assert_eq!(law.acts.as_ref().map(Vec::len), Some(57));
}

fn real_row(family: &str) -> ciris_persist::present::k5::window::PolicyRow {
    policy_rows(POLICY)
        .unwrap()
        .into_iter()
        .find(|r| r.family == family)
        .unwrap()
}

#[test]
fn a_24_hour_row_gives_its_length_in_milliseconds() {
    let t = policy_table(POLICY).unwrap();
    let r = real_row("default_content");
    assert_eq!(r.window_secs, 86_400);
    let s = window_spec(&r, &t, Some(Active::WithinK), None).unwrap();
    assert_eq!(s.secs, 86_400_000);
}

#[test]
fn a_length_that_overflows_milliseconds_is_refused_by_the_crate() {
    let mut t = policy_table(POLICY).unwrap();
    t.window_classes
        .insert("content_24h".into(), i64::MAX as u64);
    let mut r = real_row("default_content");
    r.window_secs = i64::MAX as u64;
    match window_spec(&r, &t, Some(Active::WithinK), None) {
        Err(SpecError::Policy(why)) => assert!(!why.is_empty()),
        other => panic!("{other:?}"),
    }
}

/// The close, at the lowest level callable here: the crate's rule is
/// `at - receipt_at >= spec.secs` (window.rs:714, :878), over instants in ms.
/// No seat rows are built in this file, so `window::rule` is not run.
#[test]
fn the_close_is_one_millisecond_apart() {
    let t = policy_table(POLICY).unwrap();
    let s = window_spec(
        &real_row("default_content"),
        &t,
        Some(Active::WithinK),
        None,
    )
    .unwrap();
    let opened: i64 = 1_700_000_000_000;
    let elapsed = |at: i64| at >= opened && at - opened >= s.secs;
    assert!(!elapsed(opened + 86_399_999));
    assert!(elapsed(opened + 86_400_000));
}

#[test]
fn the_real_acts_file_decodes_after_its_notes_and_a_headerless_one_is_refused() {
    assert_eq!(acts_rows(ACTS).unwrap().len(), 57);
    assert!(acts_rows("# note\nadmit\tmember\n").is_err());
}

/// The self roster's window is one day, in the unit the rows state their
/// instants in (milliseconds): a landing 23 hours after its receipt has not
/// spanned it, one 25 hours after has, and exactly the day counts.
#[test]
fn a_landing_spans_the_one_day_window_in_milliseconds() {
    const H: i64 = 3_600_000;
    let held = derived(Some("window:held:v1"), vec![], 1_000, WinCtx::default());
    let landing = |after: i64| {
        derived(
            Some("window:landed:v1"),
            vec![],
            1_000 + after,
            WinCtx::default(),
        )
    };
    assert_eq!(landing(23 * H).spans_window(&held), Some(false));
    assert_eq!(landing(24 * H - 1).spans_window(&held), Some(false));
    assert_eq!(landing(24 * H).spans_window(&held), Some(true));
    assert_eq!(landing(25 * H).spans_window(&held), Some(true));
    // dated before the receipt
    assert_eq!(landing(-H).spans_window(&held), Some(false));
}
