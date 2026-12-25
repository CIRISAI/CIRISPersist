//! The seat law (`present::tables::seat_law`): the crate builds ALL eleven
//! cells from persist's vendored tables; this holds that law equal to the law
//! of the crate's own fixture, cell by cell. A difference means persist's
//! vendored tables and the crate's law disagree.
//!
//! The fixture `tests/fixtures/kernel/seat.json` is a vendored copy of
//! `crates/ciris-kernel/tests/fixtures/seat.json` at ciris-kernel
//! `93c6a81` (tag kernel-v0.5.5; 0.5.4 makes every two-thirds enact fraction
//! strict), sha256
//! `09cf97954f46d89202511d1f823f3ae885be89e11bf9159db830025d06149ea0`.
//! v62.0.5: `seat.json` re-vendored at kernel-v0.6.22 (69bcd6a), sha256
//! `5a27fece324d051dfde122bcad18418249abffffc8b5900230ee42e873a1667e`
//! (CC pre17 drops the `election_open` act: 49 acts).
//! kernel-v0.6.26: re-vendored, sha256 `508b5d8a8e1cedf828a9cb63a60985a25ce28fa0a59563c7f4d70fb50a05911b`.
//! kernel-v0.6.28: re-vendored (rows state their payload `author`), sha256 `b50b8be225411a6d89f0ee1694bb9b51414216c25c3f7b9ee98088d5c56755f6`.
//! kernel-v0.12.0: re-vendored, sha256 `6e963e628cea8a6cd33cc38f6b49df6ab56d3626121e1cd048d4fed8a2b50913`.
//! kernel-v0.7.4 (b1e227c2): re-vendored, sha256 `7d8c2bcf5524de15d9361aeb23e978af7811496ada3133712a06c3eb22661253`.
//! The sibling `key_person.json` stays at kernel-v0.5.5: sha256
//! `fffb87cb2883b327e5896832530aa496fae271ee7bd7c2bd48e4cfc2c0f941ee` (93c6a81; 0.7.4 changed its row format).

use ciris_persist::present::k5::seat::{
    Act, ActRule, Choice, CommunityKind, Over, Policy, ScopeClass, SeatLaw,
};
use ciris_persist::present::tables::seat_law;
use serde_json::Value as J;
use std::collections::BTreeMap;

const FIXTURE: &str = include_str!("fixtures/kernel/seat.json");
const POLICY: &str = include_str!("../src/federation/namespace/governance_policy.json");
const ACTS: &str = include_str!("../src/federation/namespace/governance_policy_acts.tsv");

fn law() -> SeatLaw {
    match seat_law(POLICY, ACTS) {
        Ok(l) => l,
        Err(e) => panic!("seat_law over the vendored tables: {e:?}"),
    }
}

fn fixture_law() -> J {
    let fx: J = serde_json::from_str(FIXTURE).expect("fixture parses");
    fx.get("law").cloned().expect("the fixture's `law` object")
}

fn strings(j: &J, what: &str) -> Vec<String> {
    j.as_array()
        .unwrap_or_else(|| panic!("{what}: not a list"))
        .iter()
        .map(|x| {
            x.as_str()
                .unwrap_or_else(|| panic!("{what}: not text"))
                .to_owned()
        })
        .collect()
}

fn string_map(j: &J, what: &str) -> BTreeMap<String, Vec<String>> {
    j.as_object()
        .unwrap_or_else(|| panic!("{what}: not an object"))
        .iter()
        .map(|(k, v)| (k.clone(), strings(v, what)))
        .collect()
}

fn cell<'a>(fx: &'a J, name: &str) -> &'a J {
    fx.get(name)
        .unwrap_or_else(|| panic!("the fixture's law has no `{name}`"))
}

#[test]
fn seat_law_over_the_vendored_tables_is_ok() {
    let l = law();
    // The crate's own cells came through the tables, not the interim block.
    assert!(
        !l.policy.is_empty(),
        "policy cell filled from the policy file"
    );
    assert!(l.acts.is_some(), "acts cell filled from the acts table");
    assert!(
        l.removal_floor > 0,
        "removal_floor filled from the policy file"
    );
}

#[test]
fn cell_removal_floor() {
    assert_eq!(
        law().removal_floor as u64,
        cell(&fixture_law(), "removal_floor")
            .as_u64()
            .expect("number"),
        "removal_floor"
    );
}

#[test]
fn cell_policy() {
    let fx = fixture_law();
    let want: BTreeMap<String, Policy> = cell(&fx, "policy")
        .as_object()
        .expect("policy is an object")
        .iter()
        .map(|(k, v)| {
            let a = v.as_array().expect("a policy row");
            let n = |i: usize| a.get(i).and_then(J::as_u64).unwrap_or(0);
            let p = match a[0].as_str().expect("policy word") {
                "atleast" => Policy::AtLeast(n(1), n(2)),
                "strict" => Policy::Strict(n(1), n(2)),
                "strictfloor" => Policy::StrictFloor(n(1), n(2), n(3)),
                "recall" => Policy::Recall(n(1), n(2), n(3)),
                "one" => Policy::One,
                "declared" => Policy::Declared,
                "protocol" => Policy::Protocol,
                "ranked" => Policy::Ranked,
                "unanimous" => Policy::Unanimous,
                "weighted" => Policy::Weighted,
                "duty" if k == "duty_confer" => Policy::DutyConfer,
                "duty" if k == "duty_withdraw" => Policy::DutyWithdraw,
                "lift" => Policy::Lift,
                _ => Policy::NotACount,
            };
            (k.clone(), p)
        })
        .collect();
    // Every policy row persist's tables state is the fixture's, cell for cell.
    let got = law().policy;
    let ours: BTreeMap<String, Policy> = want
        .iter()
        .filter(|(k, _)| got.contains_key(*k))
        .map(|(k, v)| (k.clone(), *v))
        .collect();
    assert_eq!(format!("{got:?}"), format!("{ours:?}"), "policy");
    // The fixture also carries rows of the reference model's own that no
    // persist table states; they are exactly these (a new one is a surprise).
    let extra: Vec<&String> = want.keys().filter(|k| !got.contains_key(*k)).collect();
    assert_eq!(
        extra,
        [
            "election_open",
            "majority",
            "one_voice",
            "strict_two_thirds_floor_two"
        ],
        "fixture-only policy rows"
    );
}

#[test]
fn cell_acts() {
    let fx = fixture_law();
    let want: Vec<ActRule> = cell(&fx, "acts")
        .as_array()
        .expect("acts is a list")
        .iter()
        .map(|r| {
            let r = r.as_array().expect("an acts row");
            ActRule {
                act: Act::from_word(r[0].as_str().unwrap()).expect("an act"),
                scope: ScopeClass::from_word(r[1].as_str().unwrap()).expect("a scope class"),
                kind: CommunityKind::from_word(r[2].as_str().unwrap()).expect("a kind"),
                policies: strings(&r[3], "acts"),
                choice: Choice::from_word(r[4].as_str().unwrap()).expect("a choice"),
            }
        })
        .collect();
    // The Constitution's acts table at pre17 has no `election_open` row (the
    // election opening is not in this cut); the Kernel's fixture still
    // carries it. It is the ONE fixture-only act: every other row is the
    // fixture's, cell for cell, and a second difference is a surprise.
    let fixture_only: Vec<&ActRule> = want
        .iter()
        .filter(|r| r.policies == ["election_open"])
        .collect();
    assert_eq!(fixture_only.len(), 1, "fixture-only act rows");
    // The Constitution gave an agent in a family its three acts after the tag
    // these tables are vendored from (v1.0-rc24-pre2). They come with the rc24
    // tables; a fourth difference is a surprise.
    let agent_in_family: Vec<Act> = want
        .iter()
        .filter(|r| r.scope == ScopeClass::Agent && r.kind == CommunityKind::Family)
        .map(|r| r.act)
        .collect();
    assert_eq!(agent_in_family, [Act::Admit, Act::Remove, Act::Lift]);
    let want: Vec<ActRule> = want
        .iter()
        .filter(|r| r.policies != ["election_open"])
        .filter(|r| !(r.scope == ScopeClass::Agent && r.kind == CommunityKind::Family))
        .cloned()
        .collect();
    assert_eq!(
        format!("{:?}", law().acts),
        format!("{:?}", Some(want)),
        "acts"
    );
}

#[test]
fn cell_duties() {
    assert_eq!(
        law().duties,
        strings(cell(&fixture_law(), "duties"), "duties"),
        "duties"
    );
}

#[test]
fn cell_holds() {
    assert_eq!(
        law().holds,
        string_map(cell(&fixture_law(), "holds"), "holds"),
        "holds"
    );
}

#[test]
fn cell_confers() {
    let fx = fixture_law();
    let want: BTreeMap<String, (Vec<String>, Over)> = cell(&fx, "confers")
        .as_object()
        .expect("confers is an object")
        .iter()
        .map(|(k, v)| {
            let pair = v.as_array().expect("a (scopes, over) pair");
            let over = match pair[1].as_str().expect("over word") {
                "same" => Over::Same,
                "holder" => Over::Holder,
                other => panic!("confers {k}: unknown over word {other}"),
            };
            (k.clone(), (strings(&pair[0], "confers"), over))
        })
        .collect();
    assert_eq!(law().confers, want, "confers");
}

#[test]
fn cell_ends() {
    assert_eq!(
        law().ends,
        string_map(cell(&fixture_law(), "ends"), "ends"),
        "ends"
    );
}

#[test]
fn cell_final() {
    assert_eq!(
        law().final_scopes,
        strings(cell(&fixture_law(), "final"), "final"),
        "final (final_scopes)"
    );
}

#[test]
fn cell_roster_seats() {
    assert_eq!(
        law().roster_seats,
        strings(cell(&fixture_law(), "roster_seats"), "roster_seats"),
        "roster_seats"
    );
}

#[test]
fn cell_depth() {
    assert_eq!(
        law().depth as u64,
        cell(&fixture_law(), "depth").as_u64().expect("number"),
        "depth"
    );
}

#[test]
fn cell_kinds() {
    let fx = fixture_law();
    let want: BTreeMap<String, String> = cell(&fx, "kinds")
        .as_object()
        .expect("kinds is an object")
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().expect("kind word").to_owned()))
        .collect();
    let got: BTreeMap<String, String> = law()
        .kinds
        .iter()
        .map(|(k, v)| (k.clone(), v.word().to_owned()))
        .collect();
    assert_eq!(got, want, "kinds");
}
