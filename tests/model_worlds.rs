//! The model-world harness: the Kernel's model cases delivered through
//! persist's statement door, as a consumer's node receives them, in several
//! arrival orders on sqlite and postgres. Once every statement is held, each
//! case's questions are asked of the store and compared with the model's
//! answers.
//!
//! Two properties, both from the Kernel's model checks:
//!
//! 1. Order independence. Every arrival order gives the same outcome on both
//!    backends: a model check fails on any world that gives two answers in
//!    two arrival orders.
//! 2. Model agreement. That outcome is the case's expected answer (the model's,
//!    computed by `tools/kernel_vectors.py`, never typed in), except for the
//!    questions listed in [`OPEN`], and the two of [`RULED_SINCE`].
//!
//! A case's own orders (`delivery_order`, and `orders` in the Kernel's next
//! export) are used where it has them. Otherwise the orders are: every
//! permutation of a case of up to five row statements, else the mint order,
//! its reverse, and [`SHUFFLES`] seeded shuffles. Postgres runs the mint order
//! and its reverse.
//!
//! Signed objects (bundles) are not delivered, as in `tests/ask_seats.rs`.

#![cfg(feature = "sqlite")]

#[path = "common/kernel_cases.rs"]
mod kernel_cases;

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use kernel_cases::{
    ask, cases_of, duty_scope_under_delegation, is_list_change, norm, Case, Outcome,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// The minted files replayed.
const FILES: [&str; 3] = [
    "seats_minted.json",
    "persons_081_minted.json",
    "voices_minted.json",
];

/// Seeded shuffles for a case of more than five row statements.
const SHUFFLES: u64 = 4;

/// Cases asked with an anchor reader (`seat::Seats::stands` under a root),
/// which the harness does not ask: persist's `stands` is asked with root
/// `None`. Skipped here, named in the output.
const NOT_ANSWERED: [&str; 3] = [
    "seat.root.r8_grant_seats_grantee",
    "seat.root.r9_hop_not_accepted",
    "seat.root.r10_depth_cap",
];

/// Questions open with the Kernel: each must be refused, never answered
/// differently. (case id, fn)
const OPEN: [(&str, &str); 0] = [];

/// What was ruled after a case was written, each with the one answer that is right since.
///
/// v63.9.0: four people found the room of `persons.device_speaks_for_person` and name no
/// moderator, so it is locked from its founding (CC 4.5.13) and `az` takes nobody in. The
/// Kernel's vector states no fact of the lock, and its model lets `az` count.
///
/// v63.11.0 (Kernel 0.18.0, CIRISConstitution#335): in `persons.keys_agent_key` the row that puts
/// `ag` on p1's list does not name `ag`'s own record, so the place is a device's of p1. The
/// Kernel's `VECTORS.md` calls the case out of date and replaces it by two.
const RULED_SINCE: [&str; 2] = [
    r#"persons.device_speaks_for_person: "seat::conclude" {"id":"row","label":"az"} null: model answer true, persist answer false"#,
    r#"persons.keys_agent_key: "seat::person_keys" {"key":"p1"} null: model answer ["p1","p1b","p1c"], persist answer ["ag","p1","p1b","p1c"]"#,
];

fn signer() -> Arc<LocalSigner> {
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x63; 32]),
        "model-worlds".into(),
        None,
        None,
    ))
}

/// A small deterministic generator for the shuffles (no dependency).
fn xorshift(mut x: u64) -> impl FnMut() -> u64 {
    move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    }
}

fn permutations(n: usize) -> Vec<Vec<usize>> {
    fn go(prefix: &mut Vec<usize>, left: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
        if left.is_empty() {
            out.push(prefix.clone());
            return;
        }
        for i in 0..left.len() {
            let x = left.remove(i);
            prefix.push(x);
            go(prefix, left, out);
            prefix.pop();
            left.insert(i, x);
        }
    }
    let mut out = Vec::new();
    go(&mut Vec::new(), &mut (0..n).collect(), &mut out);
    out
}

/// The arrival orders of a case's row statements, by index into `c.stmts`,
/// each with a name.
fn orders_of(c: &Case, case_no: u64) -> Vec<(String, Vec<usize>)> {
    let rows: Vec<usize> = (0..c.stmts.len())
        .filter(|&i| c.stmts[i].row_id.is_some())
        .collect();
    if !c.orders.is_empty() {
        return c
            .orders
            .iter()
            .enumerate()
            .map(|(k, labels)| {
                let idx = labels
                    .iter()
                    .filter_map(|l| rows.iter().copied().find(|&i| c.stmts[i].label == *l))
                    .collect();
                (format!("case order {k}"), idx)
            })
            .collect();
    }
    if rows.len() <= 5 {
        return permutations(rows.len())
            .into_iter()
            .enumerate()
            .map(|(k, p)| {
                (
                    format!("perm {k}"),
                    p.into_iter().map(|i| rows[i]).collect(),
                )
            })
            .collect();
    }
    let mut out = vec![
        ("mint".to_owned(), rows.clone()),
        ("reverse".to_owned(), rows.iter().rev().copied().collect()),
    ];
    for k in 0..SHUFFLES {
        let mut next = xorshift(0x9E37_79B9_7F4A_7C15 ^ (case_no << 8) ^ (k + 1));
        let mut v = rows.clone();
        for i in (1..v.len()).rev() {
            let span = u64::try_from(i + 1).expect("fits");
            let j = usize::try_from(next() % span).expect("fits");
            v.swap(i, j);
        }
        out.push((format!("shuffle {k}"), v));
    }
    out
}

/// One question's outcome, as compared across orders: the normalized answer,
/// a refusal's kind, or no ask.
fn shape(o: &Outcome) -> String {
    match o {
        Outcome::Answer(v) => format!("answer {}", norm(v)),
        Outcome::Refused(e) => {
            let s = format!("{e:?}");
            let kind = s.split(['(', ' ', '{']).next().unwrap_or("?").to_owned();
            format!("refused {kind}")
        }
        Outcome::Unsupported(f) => format!("no ask for {f}"),
    }
}

/// Deliver `order` into a fresh store on `dsn` and ask every question.
/// Returns (question key, outcome shape) and the door's refusals.
async fn run(c: &Case, order: &[usize], dsn: &str) -> (Vec<(String, String)>, Vec<String>) {
    let engine = Engine::with_signer(signer(), dsn)
        .await
        .expect("construct engine");
    let mut door = Vec::new();
    for &i in order {
        let s = &c.stmts[i];
        if let Err(e) = engine.put_edition2_statement(&s.bytes, None).await {
            door.push(format!("{} refused: {e}", s.label));
        }
    }
    let dir = engine.federation_directory();
    let mut got = Vec::new();
    for q in &c.questions {
        if duty_scope_under_delegation(c, q) {
            continue;
        }
        let key = format!("{} {} {}", q["fn"], q["subject"], q["args"]);
        got.push((key, shape(&ask(dir.as_ref(), c, q).await)));
    }
    (got, door)
}

/// The expected shape of each question of `c`.
fn expected(c: &Case) -> BTreeMap<String, String> {
    c.questions
        .iter()
        .filter(|q| !duty_scope_under_delegation(c, q))
        .map(|q| {
            (
                format!("{} {} {}", q["fn"], q["subject"], q["args"]),
                format!("answer {}", norm(&q["expected"])),
            )
        })
        .collect()
}

fn is_open(c: &Case, key: &str) -> bool {
    OPEN.iter()
        .any(|(id, f)| *id == c.id && key.starts_with(&format!("\"{f}\"")))
}

/// Each question's outcomes across orders (question → shape → the orders
/// that gave it).
type Seen = BTreeMap<String, BTreeMap<String, Vec<String>>>;

/// Record one order's answers.
fn record(seen: &mut Seen, order: &str, got: Vec<(String, String)>) {
    for (k, s) in got {
        seen.entry(k)
            .or_default()
            .entry(s)
            .or_default()
            .push(order.to_owned());
    }
}

/// The two properties over one case's outcomes: one outcome in every order,
/// and that outcome the model's (or a refusal on an [`OPEN`] question).
fn judge(
    c: &Case,
    seen: &Seen,
    want: &BTreeMap<String, String>,
    report: &mut Vec<String>,
    failures: &mut Vec<String>,
) {
    for (k, shapes) in seen {
        if shapes.len() > 1 {
            failures.push(format!(
                "ORDER-DEPENDENT {}: {k}: {}",
                c.id,
                shapes
                    .iter()
                    .map(|(s, os)| format!("[{s}] in {}", os.join(", ")))
                    .collect::<Vec<_>>()
                    .join(" vs ")
            ));
            continue;
        }
        let (got, _) = shapes.iter().next().expect("one shape");
        let w = want.get(k).cloned().unwrap_or_default();
        if *got == w {
            continue;
        }
        if is_open(c, k) && got.starts_with("refused") {
            report.push(format!("OPEN {}: {k}: {got} (open with the Kernel)", c.id));
            continue;
        }
        let differs = format!("{}: {k}: model {w}, persist {got}", c.id);
        if RULED_SINCE.contains(&differs.as_str()) {
            report.push(format!("RULED SINCE {differs}"));
            continue;
        }
        failures.push(format!("DIFFERS {differs}"));
    }
}

/// Replay every case; returns the report lines and the failures.
async fn replay(pg: bool) -> (Vec<String>, Vec<String>) {
    let mut report = Vec::new();
    let mut failures = Vec::new();
    let mut unmapped: BTreeSet<String> = BTreeSet::new();
    let mut case_no = 0u64;
    let mut list_changes = (0usize, 0usize);
    for file in FILES {
        for c in cases_of(file) {
            case_no += 1;
            let n = c
                .stmts
                .iter()
                .filter_map(|st| st.row_id.as_ref())
                .filter(|r| is_list_change(&c, r))
                .count();
            if n > 0 {
                list_changes.0 += n;
                list_changes.1 += 1;
            }
            if NOT_ANSWERED.contains(&c.id.as_str()) {
                report.push(format!("SKIPPED {} (asked with an anchor reader)", c.id));
                continue;
            }
            let mut orders = orders_of(&c, case_no);
            if pg {
                orders.truncate(2);
            }
            let want = expected(&c);
            // question -> shape -> the orders that gave it
            let mut seen = Seen::new();
            let mut door_refusals: BTreeSet<String> = BTreeSet::new();
            for (name, order) in &orders {
                #[cfg(feature = "postgres")]
                let (got, door) = if pg {
                    let Some((dsn, base, db)) = fresh_pg::fresh_pg().await else {
                        report.push("skipped: CIRIS_PERSIST_TEST_PG_URL unset".into());
                        return (report, failures);
                    };
                    let r = run(&c, order, &dsn).await;
                    fresh_pg::drop_pg(&base, &db).await;
                    r
                } else {
                    run(&c, order, "sqlite::memory:").await
                };
                #[cfg(not(feature = "postgres"))]
                let (got, door) = run(&c, order, "sqlite::memory:").await;
                door_refusals.extend(door);
                for (_, s) in &got {
                    if let Some(f) = s.strip_prefix("no ask for ") {
                        unmapped.insert(f.to_owned());
                    }
                }
                record(&mut seen, name, got);
            }
            for d in &door_refusals {
                report.push(format!("DOOR {}: {d}", c.id));
            }
            judge(&c, &seen, &want, &mut report, &mut failures);
            report.push(format!(
                "CASE {} ({} orders, {} questions)",
                c.id,
                orders.len(),
                seen.len()
            ));
        }
    }
    for f in &unmapped {
        report.push(format!("UNMAPPED {f}"));
    }
    // The device-list guard of `ask` reads the rows' families: it must
    // recognise the list changes the cases hold, or it guards nothing.
    report.push(format!(
        "LIST CHANGES recognised: {} row(s) in {} case(s)",
        list_changes.0, list_changes.1
    ));
    (report, failures)
}

fn big<F, Fut>(f: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(64 << 20)
                .build()
                .expect("runtime")
                .block_on(f());
        })
        .expect("thread")
        .join()
        .expect("the test body");
}

fn check(pg: bool) {
    big(move || async move {
        let (report, failures) = replay(pg).await;
        for l in &report {
            println!("{l}");
        }
        for f in &failures {
            println!("FAILURE {f}");
        }
        assert!(
            failures.is_empty(),
            "{} questions differ from the model or depend on the order",
            failures.len()
        );
    });
}

#[test]
fn sqlite_the_kernels_cases_through_the_door_in_every_order_give_the_models_answers() {
    check(false);
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_the_kernels_cases_through_the_door_give_the_models_answers() {
    check(true);
}

/// The harness can fail. Two planted breaks, each of which it must report:
/// a row withheld in one order (ORDER-DEPENDENT), and a wrong expected answer
/// (DIFFERS).
#[test]
fn the_harness_reports_a_withheld_row_and_a_wrong_answer() {
    big(|| async {
        let c = cases_of("seats_minted.json")
            .into_iter()
            .find(|c| c.id == "seat.duty.three_founders")
            .expect("the case");
        let orders = orders_of(&c, 1);
        let full = orders[0].1.clone();
        // Withhold one row statement in a second order: each statement in turn
        // until one changes an answer (some rows are never read by a question).
        let mut caught = false;
        for drop in (0..full.len()).rev() {
            let short: Vec<usize> = full
                .iter()
                .enumerate()
                .filter(|&(i, _)| i != drop)
                .map(|(_, &x)| x)
                .collect();
            let mut seen = Seen::new();
            record(&mut seen, "full", run(&c, &full, "sqlite::memory:").await.0);
            record(
                &mut seen,
                "withheld",
                run(&c, &short, "sqlite::memory:").await.0,
            );
            let (mut report, mut failures) = (Vec::new(), Vec::new());
            judge(&c, &seen, &expected(&c), &mut report, &mut failures);
            if failures.iter().any(|f| f.starts_with("ORDER-DEPENDENT")) {
                caught = true;
                break;
            }
        }
        assert!(caught, "a withheld row is reported as order-dependent");
        // A wrong expected answer.
        let mut seen = Seen::new();
        record(&mut seen, "full", run(&c, &full, "sqlite::memory:").await.0);
        let mut want = expected(&c);
        let (k, v) = want.iter_mut().next().expect("a question");
        let k = k.clone();
        *v = "answer \"not the model's\"".to_owned();
        let (mut report, mut failures) = (Vec::new(), Vec::new());
        judge(&c, &seen, &want, &mut report, &mut failures);
        assert!(
            failures
                .iter()
                .any(|f| f.starts_with("DIFFERS") && f.contains(&k)),
            "a wrong expected answer is reported: {failures:?}"
        );
    });
}

/// A "concludes" question about a change of a device list is not asked of
/// `row_concluded`, which answers `seat::stands`: the two differ on a counted
/// change. The harness must fail such a question, never answer it.
#[test]
fn the_harness_fails_a_concludes_question_about_a_list_change() {
    big(|| async {
        let mut c = cases_of("persons_081_minted.json")
            .into_iter()
            .find(|c| c.names.values().any(|r| is_list_change(c, r)))
            .expect("a case with a device-list change");
        let label = c
            .names
            .iter()
            .find(|(_, r)| is_list_change(&c, r))
            .map(|(l, _)| l.clone())
            .expect("its label");
        c.questions = vec![serde_json::json!({
            "fn": "layers::conclude",
            "subject": { "label": label },
            "args": null,
            "expected": true,
        })];
        let full = orders_of(&c, 1)[0].1.clone();
        let mut seen = Seen::new();
        record(&mut seen, "full", run(&c, &full, "sqlite::memory:").await.0);
        let (mut report, mut failures) = (Vec::new(), Vec::new());
        judge(&c, &seen, &expected(&c), &mut report, &mut failures);
        assert!(
            failures
                .iter()
                .any(|f| f.starts_with("DIFFERS") && f.contains("of a device-list change")),
            "{} {label}: {failures:?}",
            c.id
        );
    });
}
