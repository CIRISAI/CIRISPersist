use std::collections::{BTreeMap, BTreeSet};

use ceg_store::log::Change;
use ceg_store::types::Space;
use chrono::{DateTime, Utc};
use serde_json::json;

use super::super::both::{
    an_old_store, columns_without_a_fact, differ, facts_of, kept, lines_of, put_into, set,
    takes_a_default_for,
};
use super::*;
use crate::ask::agent_record_notes::{AgentRecordNotes, Heard};
use crate::federation::attestation_admit::{
    plan_hard_case_row, AttestationStore, HardCaseAttester, PlanInstants, PlannedHardCase,
};
use crate::federation::blackhole::compute_blackhole_row_hash;
use crate::federation::edition2::contact::{ContactKind, DialHint};
use crate::federation::edition2::store::StatementCursor;
use crate::federation::{BlackholeRules, FederationDirectory, HardCaseEvent, HardCaseFilter};
use crate::store::ceg::{spaces, CegBackend, Failed};
use crate::store::sqlite::SqliteBackend;

/// All the facts of a store, by space and key.
type Facts = BTreeMap<(Space, Vec<u8>), Vec<u8>>;

/// This device's content master, for both stores.
const MASTER: [u8; 32] = [7; 32];

const AGENTS: [&str; 2] = ["agent-a", "agent-b"];

/// What this part writes, space by space.
const OF_NOTES: &[Space] = &[
    spaces::AGENT_NOTES,
    spaces::AGENT_NOTES_NAMED,
    spaces::AGENT_NOTES_GIVEN,
    spaces::AGENT_VIEWS,
    spaces::AGENT_BESIDE,
    spaces::AGENT_ORIGIN,
    spaces::AGENT_FEED,
];
#[cfg(feature = "cirisgraph")]
const OF_THE_GRAPH: &[Space] = &[
    spaces::GRAPH_NODES,
    spaces::GRAPH_EDGES,
    spaces::GRAPH_EDGES_AT,
];

fn given() -> Given {
    Given {
        master: Some(zeroize::Zeroizing::new(MASTER)),
    }
}

fn at(s: &str) -> DateTime<Utc> {
    s.parse().expect("a time")
}

fn only(all: &Facts, of: &[Space]) -> Facts {
    let of = all.iter().filter(|((space, _), _)| of.contains(space));
    of.map(|(k, v)| (k.clone(), v.clone())).collect()
}

fn in_space(all: &Facts, space: Space) -> usize {
    all.keys().filter(|(s, _)| *s == space).count()
}

/// The new store's own record of the master, as its own door keeps it (the part "blobs" moves the line).
async fn keep_master(new: &CegBackend, master: [u8; 32]) {
    use base64::Engine as _;
    let text = base64::engine::general_purpose::STANDARD.encode(master);
    let row = json!({"kind": "software", "key": text, "descriptor": "a test", "made": ""});
    let put = new.store("a test", move |store| {
        let value = row.to_string();
        let change = Change {
            space: spaces::CONTENT_MASTER,
            key: crate::store::ceg::blobs::facts::ONLY,
            value: Some(value.as_bytes()),
        };
        Ok::<_, Failed<crate::store::Error>>(store.change(&[change])?)
    });
    put.await.expect("the master is kept");
    assert_eq!(
        new.load_or_init_content_master().await.expect("a master"),
        master
    );
}

// ---- what SQLite's own doors write

fn id(n: u64) -> [u8; 32] {
    crate::store::ceg::blobs::facts::hash(&format!("id {n}"))
}

fn writer(n: u64) -> Writer {
    Writer {
        key: format!("key-{}", n % 3),
        store: StoreMark::of("x", &(n / 3 % 2).to_string()),
    }
}

/// A note. Of the row 4 and 8 the agent forgot the record (no name), and of 3 and 6 nobody says where the records began.
fn note(row: u64, name: u64, by: u64) -> Note {
    let mut seen = Seen::default();
    seen.count_in(&writer(by), 100 + row);
    seen.count_in(&writer(by + 1), 7);
    Note {
        row: RowId(id(row)),
        name_key: id(1_000 + name),
        name: (!row.is_multiple_of(4)).then(|| format!("graph/node/LOCAL/user/Quagga-{name}")),
        by: writer(by),
        seen,
        origin: (!row.is_multiple_of(3)).then(|| Origin {
            since_ms: 5 + row,
            store: writer(by).store,
        }),
    }
}

fn view(rows: &[u64], graph_version: i32) -> View {
    View {
        shown: rows.iter().map(|n| RowId(id(*n))).collect(),
        graph_version,
    }
}

/// (row, name, writer): the notes of the first agent; and one of the second.
const NOTES: [(u64, u64, u64); 5] = [(1, 1, 0), (2, 1, 0), (3, 2, 1), (4, 2, 2), (5, 3, 0)];
const OF_THE_SECOND: (u64, u64, u64) = (6, 1, 0);

fn hints(node: &str, full: bool) -> DialHints {
    DialHints {
        node: node.into(),
        transport_identity: vec![3; 64],
        hints: if full {
            vec![
                DialHint {
                    tag: 1,
                    body: vec![1, 2, 3],
                },
                DialHint {
                    tag: 9,
                    body: vec![],
                },
            ]
        } else {
            vec![]
        },
        identity: full.then(|| "an identity".to_owned()),
        kind: full.then_some(ContactKind::User),
        recorded_at_ms: 1_700_000_000_123,
    }
}

/// The same event, whoever saw it: `n` names it. Each has its own instant, so that no list has two of one.
fn event(n: u64) -> HardCaseEvent {
    HardCaseEvent {
        event_id: format!("event-{n}"),
        kind: ["contradiction", "admin", "watch:late"][(n % 3) as usize].into(),
        target_key_id: n.is_multiple_of(2).then(|| format!("Quokka-{n}")),
        subject_key_id: None,
        detail: json!({"n": n, "list": [1, 2.50, null]}),
        emitted_at: at("2026-03-04T05:06:07Z") + chrono::TimeDelta::seconds(n as i64),
        emitter_key_id: "whoever says so".into(),
    }
}

fn seen_by(node: &str, event: &HardCaseEvent) -> PlannedHardCase {
    let by = HardCaseAttester {
        key_id: node.into(),
        identity_type: "agent".into(),
    };
    let now = at("2026-03-04T05:06:07.123456789Z");
    let instants = PlanInstants {
        fold_at: now,
        received_at: now,
    };
    plan_hard_case_row(event, &by, instants).expect("a plan")
}

/// Two nodes see one event, and a third another: the row of the second is another line, under the id that has its key in it.
const CASES: [(&str, u64); 4] = [("node a", 1), ("node b", 1), ("node a", 2), ("node c", 3)];

#[cfg(feature = "cirisgraph")]
mod graph {
    use super::*;
    use crate::graph::sqlite::SqliteGraphBackend;
    use crate::graph::{GraphEdge, GraphNode, GraphScope};

    fn micros(us: i64) -> DateTime<Utc> {
        DateTime::from_timestamp_micros(1_790_000_000_000_000 + us).expect("a time")
    }

    /// (id, scope, version, instant). Of the instants that are even the node is signed, of those that are a multiple of three its key is named.
    pub(super) const NODES: [(&str, GraphScope, i32, i64); 4] = [
        ("user/1", GraphScope::Local, 1, 2),
        ("user/1", GraphScope::Identity, 2, 3),
        ("user/2", GraphScope::Local, 5, 6),
        ("loop", GraphScope::Local, 1, 9),
    ];

    /// (id, ends, scope, instant, weight).
    #[allow(clippy::type_complexity)]
    pub(super) const EDGES: [(&str, (&str, &str), GraphScope, i64, Option<f64>); 4] = [
        ("e1", ("user/1", "user/2"), GraphScope::Local, 10, None),
        ("e2", ("user/2", "user/1"), GraphScope::Local, 20, Some(1.5)),
        (
            "e3",
            ("loop", "loop"),
            GraphScope::Local,
            30,
            Some(f64::INFINITY),
        ),
        ("e4", ("user/1", "user/2"), GraphScope::Identity, 40, None),
    ];

    pub(super) fn node(n: usize) -> GraphNode {
        let (id, scope, version, us) = NODES[n];
        GraphNode {
            node_id: id.into(),
            scope,
            node_type: "user".into(),
            attributes: json!({"note": "words", "n": us, "list": [1, 2.50, null]}),
            version,
            updated_by: "test".into(),
            updated_at: micros(us),
            created_at: micros(us - 5),
            signature: (us % 2 == 0).then(|| "signed".into()),
            signing_key_id: (us % 3 == 0).then(|| "a key".into()),
            signature_verified: us % 3 == 0,
        }
    }

    pub(super) fn edge(n: usize) -> GraphEdge {
        let (id, ends, scope, us, weight) = EDGES[n];
        GraphEdge {
            edge_id: id.into(),
            source_node_id: ends.0.into(),
            target_node_id: ends.1.into(),
            scope,
            relationship: ["KNOWS", "OWNS"][us as usize / 10 % 2].into(),
            weight,
            attributes: json!({"since": us}),
            created_at: micros(us),
        }
    }

    pub(super) async fn write(old: &SqliteBackend) {
        use crate::graph::GraphService as _;
        let g = SqliteGraphBackend::new(old.conn_handle());
        for n in 0..NODES.len() {
            g.upsert_node(node(n), 0, false).await.expect("a node");
        }
        for n in 0..EDGES.len() {
            g.upsert_edge(edge(n), false).await.expect("an edge");
        }
    }

    /// Every read of the graph's six doors that the part moves.
    pub(super) async fn answers<G: crate::graph::GraphService>(g: &G) -> Vec<String> {
        use crate::graph::EdgeDirection;
        let mut all = vec![];
        let ids = ["user/1", "user/2", "loop", "default time", "nobody"];
        for scope in [
            GraphScope::Local,
            GraphScope::Identity,
            GraphScope::Community,
        ] {
            for id in ids {
                all.push(format!("{:?}", g.get_node(id, scope).await));
                for way in [EdgeDirection::Both, EdgeDirection::Outgoing] {
                    all.push(format!(
                        "{:?}",
                        g.get_edges_for_node(id, scope, way, None).await
                    ));
                }
            }
        }
        all
    }

    /// The same calls to the new store's doors.
    pub(super) async fn replay(new: &CegBackend) {
        use crate::graph::GraphService as _;
        for n in 0..NODES.len() {
            new.upsert_node(node(n), 0, false).await.expect("a node");
        }
        for n in 0..EDGES.len() {
            new.upsert_edge(edge(n), false).await.expect("an edge");
        }
    }
}

/// The store that SQLite's own doors write: at least two lines in each table, each column that may be empty set in one and empty in another.
async fn by_doors(old: &SqliteBackend) {
    // a row needs its signer's key there, and the keys are not what is looked at here
    set(old, "PRAGMA foreign_keys = OFF", &[]);
    for (by, n) in CASES {
        let held = old.store_planned_hard_case(seen_by(by, &event(n))).await;
        held.expect("a case");
    }
    for (node, full) in [("node a", true), ("node b", false)] {
        old.put_dial_hints(&hints(node, full)).await.expect("hints");
    }
    old.blackhole_upsert(&[1; 16], Some(at("2030-01-01T00:00:00Z")), Some("noise"))
        .await
        .expect("a rule");
    old.blackhole_upsert(&[2; 16], None, None)
        .await
        .expect("a rule");
    for _ in 0..2 {
        old.blackhole_record_hit(&[1; 16]).await.expect("a hit");
    }
    for (row, name, by) in NOTES {
        let note = note(row, name, by);
        old.agent_record_note(AGENTS[0], &note)
            .await
            .expect("a note");
    }
    let (row, name, by) = OF_THE_SECOND;
    old.agent_record_note(AGENTS[1], &note(row, name, by))
        .await
        .expect("a note");
    // one is given to a set of keys, the others to nobody yet
    let granted = old.agent_record_granted(&RowId(id(1)), &id(3_000)).await;
    granted.expect("granted");
    for (agent, name, shown, version) in [
        (AGENTS[0], 1, &[1, 2][..], 3),
        (AGENTS[0], 2, &[][..], View::FORGOTTEN_BESIDE),
        (AGENTS[1], 1, &[6][..], 0),
    ] {
        let (key, view) = (id(1_000 + name), view(shown, version));
        let put = old.set_agent_record_view(agent, &key, Some(&view));
        put.await.expect("a view");
    }
    for (n, agent) in AGENTS.into_iter().enumerate() {
        let n = n as u64;
        let origin = Origin {
            since_ms: 5 + n,
            store: writer(n).store,
        };
        let heard = Heard {
            origin,
            at_us: -9 + n as i64,
        };
        old.set_agent_record_origin(agent, &heard)
            .await
            .expect("origin");
        let cursor = StatementCursor {
            admitted_us: 1_790_000_000_000_000 + n as i64,
            statement_id: id(77 + n),
        };
        old.set_agent_record_feed(agent, &cursor)
            .await
            .expect("feed");
    }
    #[cfg(feature = "cirisgraph")]
    graph::write(old).await;
}

/// What no door writes: every column that may be empty, set; and the time that a column's default makes.
async fn the_old_store() -> SqliteBackend {
    let old = an_old_store().await;
    fill(&old).await;
    old
}

/// The same in a store that is there, with the lines of the other parts.
pub(in crate::store::ceg) async fn fill(old: &SqliteBackend) {
    by_doors(old).await;
    let case = seen_by("node c", &event(3)).row.attestation_id;
    let sql = "UPDATE federation_attestations SET weight = 0.5, expires_at = '2027-01-02T03:04:05.5+00:00', \
               scrub_signature_classical = 'classical', scrub_signature_pqc = 'pqc', pqc_completed_at = '2026-05-05T06:07:08+00:00', \
               withdraws_admission_rule = 3, subject_key_ids = '[\"s1\",\"s2\"]', tier = 'federation', promoted_at = '2026-06-06T00:00:00+00:00', \
               additional_scrubs = '[{\"scrub_key_id\":\"k\",\"scrub_signature_classical\":\"c\",\"scrub_signature_pqc\":\"p\",\"cosigned_at\":\"2026-01-01T00:00:00.000Z\"}]', \
               original_content_hash = x'ab' WHERE attestation_id = ?1";
    assert_eq!(set(old, sql, &[case.into()]), 1);
    #[cfg(feature = "cirisgraph")]
    {
        let sql = "INSERT INTO cirisgraph_nodes (node_id, scope, node_type, attributes, updated_by) VALUES ('default time', 'LOCAL', 'user', '{}', 'test')";
        assert_eq!(set(old, sql, &[]), 1);
    }
}

// ---- the tests

async fn notes_answer<S: AgentRecordNotes>(s: &S) -> Vec<String> {
    let mut all = vec![format!("{:?}", s.agent_record_readers().await)];
    for n in 0..8 {
        all.push(format!("{:?}", s.agent_record_noted(&RowId(id(n))).await));
    }
    for a in AGENTS {
        all.push(format!("{:?}", s.agent_records_noted(a).await));
        all.push(format!("{:?}", s.agent_record_writers(a).await));
        all.push(format!("{:?}", s.agent_records_forgotten_beside(a).await));
        all.push(format!("{:?}", s.agent_record_origin(a).await));
        all.push(format!("{:?}", s.agent_record_feed(a).await));
        for n in 0..4 {
            let key = id(1_000 + n);
            all.push(format!("{:?}", s.agent_record_versions(a, &key).await));
            all.push(format!("{:?}", s.agent_record_view(a, &key).await));
        }
        for by in 0..6 {
            for set in 0..2 {
                let owed = s
                    .agent_records_to_grant(a, &writer(by), &id(3_000 + set), 9)
                    .await;
                all.push(format!("{owed:?}"));
            }
        }
    }
    all
}

async fn hard_cases_answer(d: &dyn FederationDirectory) -> Vec<String> {
    let mut all = vec![];
    for kind in [None, Some("admin"), Some("nothing")] {
        let filter = HardCaseFilter {
            kind: kind.map(Into::into),
            ..HardCaseFilter::default()
        };
        all.push(format!("{:?}", d.list_hard_case_events(filter).await));
    }
    all
}

async fn rules_answer(d: &dyn BlackholeRules) -> Vec<String> {
    let mut all = d.blackhole_list().await.expect("a list");
    all.sort_by(|a, b| a.identity_hash.cmp(&b.identity_hash));
    all.iter().map(|r| format!("{r:?}")).collect()
}

/// What the three groups say is said by the new store, and nothing is lost of what they do not say.
#[tokio::test]
async fn the_moved_facts_answer_as_sqlite() {
    let (old, given) = (the_old_store().await, given());
    let all = facts_of(&old, TABLES, &given);
    // the lines come out the same at each run
    let conn = old.conn_handle();
    for table in TABLES {
        let conn = conn.lock();
        assert_eq!(
            lines_of(&conn, table, &given),
            lines_of(&conn, table, &given),
            "{}",
            table.name
        );
    }
    let counts = [
        (spaces::ATTESTATIONS, 4),
        (spaces::DIAL_HINTS, 2),
        (spaces::BLACKHOLE, 2),
        (spaces::AGENT_NOTES, 6),
        (spaces::AGENT_NOTES_NAMED, 6),
        (spaces::AGENT_NOTES_GIVEN, 6),
        (spaces::AGENT_VIEWS, 3),
        (spaces::AGENT_BESIDE, 1),
        (spaces::AGENT_ORIGIN, 2),
        (spaces::AGENT_FEED, 2),
    ];
    for (space, n) in counts {
        assert_eq!(in_space(&all, space), n, "{}", spaces::name_of(space));
    }
    // five nodes, four edges, and the edge of a node to itself has one end
    #[cfg(feature = "cirisgraph")]
    for (space, n) in [
        (spaces::GRAPH_NODES, 5),
        (spaces::GRAPH_EDGES, 4),
        (spaces::GRAPH_EDGES_AT, 7),
    ] {
        assert_eq!(in_space(&all, space), n, "{}", spaces::name_of(space));
    }
    let new = CegBackend::open_in_memory().await.expect("a store");
    keep_master(&new, MASTER).await;
    put_into(&new, &old, TABLES, &given).await;

    let (was, is) = (hard_cases_answer(&old).await, hard_cases_answer(&new).await);
    assert!(was.iter().all(|a| a.starts_with("Ok(")), "{was:?}");
    assert!(was[0].contains("event-1") && was[0].contains("event-3"));
    assert_eq!(was, is);
    assert_eq!(rules_answer(&old).await, rules_answer(&new).await);
    assert_eq!(
        format!("{:?}", old.list_dial_hints().await),
        format!("{:?}", new.list_dial_hints().await)
    );
    for node in ["node a", "node b", "node c"] {
        let (was, is) = (
            old.dial_hints_for(node).await,
            new.dial_hints_for(node).await,
        );
        assert_eq!(format!("{was:?}"), format!("{is:?}"), "{node}");
    }
    let (was, is) = (notes_answer(&old).await, notes_answer(&new).await);
    assert!(was.iter().all(|a| a.starts_with("Ok(")), "{was:?}");
    assert_eq!(was, is);
    // the feed finds the same place, and the records that came to nobody are still owed to the set that the one was given to
    let cursor = new.agent_record_feed(AGENTS[1]).await.expect("a read");
    assert_eq!(cursor.map(|c| c.statement_id), Some(id(78)));
    let by = writer(0);
    let owed = new
        .agent_records_to_grant(AGENTS[0], &by, &id(3_000), 9)
        .await
        .expect("a read");
    assert!(owed.iter().all(|n| n.row != RowId(id(1))) && !owed.is_empty());
    #[cfg(feature = "cirisgraph")]
    {
        let g = crate::graph::sqlite::SqliteGraphBackend::new(old.conn_handle());
        let (was, is) = (graph::answers(&g).await, graph::answers(&new).await);
        assert!(was.iter().any(|a| a.contains("Some(GraphNode")), "{was:?}");
        assert!(was.iter().any(|a| a.contains("default time")));
        assert_eq!(was, is);
    }
}

/// The new store's own doors write the same facts for the same calls, so there is one encoding. Except for what the clock gives: where a rule was first said,
/// and with it the hash of the rule.
#[tokio::test]
async fn the_facts_are_those_that_the_doors_write() {
    let (old, given) = (an_old_store().await, given());
    by_doors(&old).await;
    let want = facts_of(&old, TABLES, &given);
    let own = CegBackend::open_in_memory().await.expect("a store");
    keep_master(&own, MASTER).await;
    for (by, n) in CASES {
        let held = own.store_planned_hard_case(seen_by(by, &event(n))).await;
        held.expect("a case");
    }
    for (node, full) in [("node a", true), ("node b", false)] {
        own.put_dial_hints(&hints(node, full)).await.expect("hints");
    }
    own.blackhole_upsert(&[1; 16], Some(at("2030-01-01T00:00:00Z")), Some("noise"))
        .await
        .expect("a rule");
    own.blackhole_upsert(&[2; 16], None, None)
        .await
        .expect("a rule");
    for _ in 0..2 {
        own.blackhole_record_hit(&[1; 16]).await.expect("a hit");
    }
    for (row, name, by) in NOTES {
        let note = note(row, name, by);
        own.agent_record_note(AGENTS[0], &note)
            .await
            .expect("a note");
    }
    let (row, name, by) = OF_THE_SECOND;
    own.agent_record_note(AGENTS[1], &note(row, name, by))
        .await
        .expect("a note");
    let granted = own.agent_record_granted(&RowId(id(1)), &id(3_000)).await;
    granted.expect("granted");
    for (agent, name, shown, version) in [
        (AGENTS[0], 1, &[1, 2][..], 3),
        (AGENTS[0], 2, &[][..], View::FORGOTTEN_BESIDE),
        (AGENTS[1], 1, &[6][..], 0),
    ] {
        let (key, view) = (id(1_000 + name), view(shown, version));
        let put = own.set_agent_record_view(agent, &key, Some(&view));
        put.await.expect("a view");
    }
    for (n, agent) in AGENTS.into_iter().enumerate() {
        let n = n as u64;
        let origin = Origin {
            since_ms: 5 + n,
            store: writer(n).store,
        };
        let heard = Heard {
            origin,
            at_us: -9 + n as i64,
        };
        own.set_agent_record_origin(agent, &heard)
            .await
            .expect("origin");
        let cursor = StatementCursor {
            admitted_us: 1_790_000_000_000_000 + n as i64,
            statement_id: id(77 + n),
        };
        own.set_agent_record_feed(agent, &cursor)
            .await
            .expect("feed");
    }
    #[cfg(feature = "cirisgraph")]
    graph::replay(&own).await;

    let mut of = vec![spaces::ATTESTATIONS, spaces::DIAL_HINTS];
    of.extend(OF_NOTES);
    #[cfg(feature = "cirisgraph")]
    of.extend(OF_THE_GRAPH);
    let is = kept(&own, Vec::leak(of.clone())).await;
    let want_plain = only(&want, &of);
    assert_eq!(is, want_plain, "{:?}", differ(&is, &want_plain));

    // the rules: the same but for when they were first said
    let rules = kept(&own, &[spaces::BLACKHOLE]).await;
    let moved = only(&want, &[spaces::BLACKHOLE]);
    assert_eq!(
        rules.keys().collect::<Vec<_>>(),
        moved.keys().collect::<Vec<_>>()
    );
    for (key, value) in &moved {
        let (was, is): (BlackholeRecord, BlackholeRecord) = (
            serde_json::from_slice(value).expect("a rule"),
            serde_json::from_slice(&rules[key]).expect("a rule"),
        );
        // its hash is that of its words
        let hash =
            compute_blackhole_row_hash(&was.identity_hash, &was.until, &was.reason, &was.added_at);
        assert_eq!(was.persist_row_hash, hash.expect("a hash"));
        let (added_at, persist_row_hash) = (is.added_at, is.persist_row_hash.clone());
        let the_clock = BlackholeRecord {
            added_at,
            persist_row_hash,
            ..was
        };
        assert_eq!(the_clock, is);
    }
}

/// The columns of a line that every fact has; those that no fact has are said, with the reason; and what does not read is an error and no default.
#[tokio::test]
async fn every_column_counts() {
    let (old, given) = (the_old_store().await, given());
    let names: BTreeSet<_> = TABLES.iter().map(|t| t.name).collect();
    #[cfg(feature = "cirisgraph")]
    assert_eq!(names.len(), 9);
    #[cfg(not(feature = "cirisgraph"))]
    assert_eq!(names.len(), 7);
    for table in names {
        let without = columns_without_a_fact(&old, table, TABLES, &given);
        let said: BTreeSet<String> = LEFT_OUT
            .iter()
            .filter(|(t, _, _)| *t == table)
            .map(|(_, column, _)| (*column).to_owned())
            .collect();
        assert_eq!(without, said, "{table}");
        let defaults = takes_a_default_for(&old, table, TABLES, &given);
        assert!(defaults.is_empty(), "{table}: {defaults:?}");
    }
    // every entry of the list is for a table that is moved, and says why
    for (table, column, why) in LEFT_OUT {
        assert!(TABLES.iter().any(|t| t.name == *table), "{table}");
        assert!(!column.is_empty() && why.len() > 20, "{table}.{column}");
    }
}

/// A text that has a form is an error where it is wrong, and the error names the column. Among them the lines that are no hard case, which are no more
/// skipped than any other.
#[tokio::test]
async fn a_text_that_has_a_form_is_an_error() {
    let (old, given) = (the_old_store().await, given());
    let conn = old.conn_handle();
    let conn = conn.lock();
    conn.execute_batch("PRAGMA ignore_check_constraints = ON; PRAGMA foreign_keys = OFF")
        .expect("no rules");
    // one that is no JSON SQLite does not take: other columns of the table are made from it
    #[allow(unused_mut)]
    let mut cases = vec![
        ("federation_attestations", "asserted_at", "'soon'"),
        ("federation_attestations", "expires_at", "'2026-13-45'"),
        ("federation_attestations", "scrub_timestamp", "'1.5'"),
        ("federation_attestations", "subject_key_ids", "'{}'"),
        ("federation_attestations", "additional_scrubs", "'[1]'"),
        ("federation_attestations", "withdraws_admission_rule", "300"),
        ("federation_attestations", "tier", "'another'"),
        ("federation_attestations", "cohort_scope", "'nowhere'"),
        ("ceg_dial_hints", "body", "'not json'"),
        ("ceg_dial_hints", "node", "'another'"),
        ("ceg_dial_hints", "recorded_at_ms", "5"),
        ("blackhole_rules", "identity_hash", "x'0102'"),
        ("blackhole_rules", "until", "'someday'"),
        ("blackhole_rules", "added_at", "'yesterday'"),
        ("blackhole_rules", "hits", "-1"),
        ("local_agent_records", "row_id", "x'01'"),
        ("local_agent_records", "name_key", "x'01'"),
        ("local_agent_records", "store", "x'0102'"),
        ("local_agent_records", "seen", "x'ff'"),
        ("local_agent_records", "origin", "x'ff'"),
        ("local_agent_records", "granted_to", "x'01'"),
        ("local_agent_record_views", "name_key", "x'01'"),
        ("local_agent_record_views", "shown", "x'01'"),
        ("local_agent_record_views", "graph_version", "4294967296"),
        ("local_agent_record_origins", "origin", "x'ff'"),
        ("local_agent_record_feed", "statement_id", "x'01'"),
    ];
    #[cfg(feature = "cirisgraph")]
    cases.extend([
        ("cirisgraph_nodes", "scope", "'NOWHERE'"),
        ("cirisgraph_nodes", "attributes", "'{'"),
        ("cirisgraph_nodes", "updated_at", "'never'"),
        ("cirisgraph_nodes", "created_at", "'never'"),
        ("cirisgraph_nodes", "version", "0"),
        ("cirisgraph_nodes", "signature_verified", "2"),
        ("cirisgraph_edges", "scope", "'NOWHERE'"),
        ("cirisgraph_edges", "attributes", "'{'"),
        ("cirisgraph_edges", "created_at", "'never'"),
    ]);
    for (table, column, to) in cases {
        conn.execute_batch("SAVEPOINT form").expect("a savepoint");
        let sql = format!(
            "UPDATE {table} SET {column} = {to} WHERE rowid = (SELECT min(rowid) FROM {table})"
        );
        conn.execute(&sql, []).expect("set");
        let of = TABLES.iter().filter(|t| t.name == table);
        let wrong: Vec<_> = of
            .flat_map(|t| lines_of(&conn, t, &given))
            .filter_map(|(_, facts)| facts.err())
            .collect();
        conn.execute_batch("ROLLBACK TO form; RELEASE form")
            .expect("as it was");
        assert!(
            wrong.iter().any(|w| w.0 == column),
            "{table}.{column}: {wrong:?}"
        );
    }
}

/// Of an attestation that is no hard case nothing comes, and it is no damage: another kind of row, or a row that is of another dimension.
#[tokio::test]
async fn nothing_comes_of_an_attestation_that_is_no_hard_case() {
    let (old, given) = (the_old_store().await, given());
    let conn = old.conn_handle();
    let conn = conn.lock();
    let of = TABLES.iter().find(|t| t.name == "federation_attestations");
    let of = of.expect("its part");
    let nothing = || {
        let lines = lines_of(&conn, of, &given).into_iter();
        let empty = lines.map(|(_, facts)| facts.expect("it reads").is_empty());
        empty.filter(|is| *is).count()
    };
    assert_eq!(nothing(), 0);
    for set in [
        "attestation_type = 'delegates_to'",
        r#"attestation_envelope = '{"dimension":"another:one"}'"#,
        "attestation_envelope = '{}'",
    ] {
        conn.execute_batch("SAVEPOINT form").expect("a savepoint");
        let sql = format!("UPDATE federation_attestations SET {set} WHERE rowid = (SELECT min(rowid) FROM federation_attestations)");
        assert_eq!(conn.execute(&sql, []).expect("set"), 1);
        assert_eq!(nothing(), 1, "{set}");
        conn.execute_batch("ROLLBACK TO form; RELEASE form")
            .expect("as it was");
    }
}

/// The graph's keys have the content master in them: where there is none every line of the two tables is an error that says so, and no other table asks.
#[tokio::test]
async fn the_master_is_asked_by_the_graph_and_by_no_other() {
    let old = the_old_store().await;
    let conn = old.conn_handle();
    let conn = conn.lock();
    let none = Given::default();
    for table in TABLES {
        let lines = lines_of(&conn, table, &none);
        assert!(!lines.is_empty(), "{}", table.name);
        let of_the_graph = table.name.starts_with("cirisgraph_");
        assert_eq!(table.needs_the_master, of_the_graph, "{}", table.name);
        for (_, facts) in lines {
            match facts {
                Err(e) => assert!(of_the_graph && e == NotRead("the content master")),
                Ok(f) => assert!(!of_the_graph && !f.is_empty()),
            }
        }
    }
}

/// No text of a person in the name of a line or in a key: the agents, the nodes of the graph and of the dial hints, and the words of a note do not stand in
/// any of them, and the keys of a record's name are not the hash of the name without the master.
#[tokio::test]
async fn no_text_of_a_person_is_in_a_key() {
    let (old, given) = (the_old_store().await, given());
    let texts: Vec<&[u8]> = [
        "agent-a",
        "agent-b",
        "user/1",
        "user/2",
        "loop",
        "default time",
        "node a",
        "node b",
        "Quagga",
    ]
    .iter()
    .map(|t| t.as_bytes())
    .collect();
    let has = |haystack: &[u8], needle: &[u8]| haystack.windows(needle.len()).any(|w| w == needle);
    let all = facts_of(&old, TABLES, &given);
    for (space, key) in all.keys() {
        // the key of an attestation is the id of the row, which is a hash that is made into a UUID
        for text in &texts {
            assert!(!has(key, text), "{}", spaces::name_of(*space));
        }
    }
    let conn = old.conn_handle();
    let conn = conn.lock();
    for table in TABLES {
        for (name, _) in lines_of(&conn, table, &given) {
            let bytes = hex::decode(&name).expect("a name in hex");
            for text in &texts {
                assert!(!has(&bytes, text), "{}", table.name);
            }
        }
    }
}

/// A line gives all its facts or none, and the same line gives the same bytes at each run, whatever the lines before it were.
#[tokio::test]
async fn a_line_that_does_not_read_gives_no_fact() {
    let (old, given) = (the_old_store().await, given());
    let conn = old.conn_handle();
    let conn = conn.lock();
    conn.execute_batch("PRAGMA ignore_check_constraints = ON; PRAGMA foreign_keys = OFF")
        .expect("no rules");
    // a note that does not read gives none of its three facts, and the others give all three
    conn.execute_batch("SAVEPOINT one").expect("a savepoint");
    conn.execute("UPDATE local_agent_records SET seen = x'ff' WHERE row_id = (SELECT min(row_id) FROM local_agent_records)", [])
        .expect("set");
    let lines = lines_of(
        &conn,
        TABLES
            .iter()
            .find(|t| t.name == "local_agent_records")
            .expect("a table"),
        &given,
    );
    conn.execute_batch("ROLLBACK TO one; RELEASE one")
        .expect("as it was");
    let (bad, good): (Vec<_>, Vec<_>) = lines.iter().partition(|(_, f)| f.is_err());
    assert_eq!(bad.len(), 1);
    assert!(good
        .iter()
        .all(|(_, f)| f.as_ref().is_ok_and(|f| f.len() == 3)));
    assert_eq!(bad[0].1, Err(NotRead("seen")));
}
