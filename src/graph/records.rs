//! v63.7.0 -- **a graph node or edge as a record of the agent's**
//! ([`crate::ask::agent_records`]): the name it has there, its content, and
//! what several versions written without knowing of each other come to. Pure:
//! the same versions come to the same node in every place the agent runs in.
//!
//! A NODE is merged by attribute: of each, the value set last stands. An edge
//! never changes once it is there; of two versions the later one stands.

use super::types::{GraphEdge, GraphNode, GraphScope};
use super::Error;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

/// What showing records needs of a graph beside [`super::GraphService`], where
/// an edge is only ever inserted.
pub(crate) trait DropEdge: Send + Sync {
    /// Delete the edge `edge_id`, where it is there.
    fn drop_edge(
        &self,
        edge_id: &str,
    ) -> impl std::future::Future<Output = Result<(), Error>> + Send;
}

/// **The id of an edge, in every store and every place the agent runs in.** On
/// Postgres the column is a `uuid`, and the agent names an edge
/// `{source}->{target}->{relationship}` (CIRISPersist#73).
///
/// - An id that parses as a UUID is that, in the lowercased hyphenated form.
/// - From any other a UUIDv5 is derived under a fixed namespace, a pure hash:
///   the same id again gives the same UUID, so `ON CONFLICT (edge_id) DO
///   NOTHING` still finds it, and two distinct ids do not collide.
///
/// The migration of an agent's older database maps the ids by it too, whatever
/// the store it moves to.
pub(crate) fn canonical_edge_uuid(edge_id: &str) -> String {
    if let Ok(parsed) = edge_id.parse::<uuid::Uuid>() {
        return parsed.to_string();
    }
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, edge_id.as_bytes()).to_string()
}

/// A node or an edge, by what names its record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Item {
    Node(GraphScope, String),
    /// By its [`canonical_edge_uuid`].
    Edge(GraphScope, String),
}

impl Item {
    /// The edge with this id in the graph.
    pub(crate) fn edge(scope: GraphScope, edge_id: &str) -> Self {
        Self::Edge(scope, canonical_edge_uuid(edge_id))
    }

    /// The record's name.
    pub(crate) fn name(&self) -> String {
        match self {
            Self::Node(scope, id) => format!("graph/node/{}/{id}", scope.as_sql_str()),
            Self::Edge(scope, id) => format!("graph/edge/{}/{id}", scope.as_sql_str()),
        }
    }

    /// The item a record of this name is about; `None` for a record of
    /// something else.
    pub(crate) fn of_name(name: &str) -> Option<Self> {
        let (kind, rest) = name.strip_prefix("graph/")?.split_once('/')?;
        let (scope, id) = rest.split_once('/')?;
        let scope = GraphScope::from_sql_str(scope)?;
        match kind {
            "node" => Some(Self::Node(scope, id.to_owned())),
            "edge" => Some(Self::Edge(scope, id.to_owned())),
            _ => None,
        }
    }
}

/// The form of the content written here.
const FORM: u8 = 1;

fn from_json<T: for<'a> Deserialize<'a>>(content: &[u8], form: impl Fn(&T) -> u8) -> Option<T> {
    let it: T = serde_json::from_slice(content).ok()?;
    (form(&it) == FORM).then_some(it)
}

fn to_json<T: Serialize>(it: &T) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(it).map_err(|e| Error::Internal(format!("a record's content: {e}")))
}

/// `v` as one text, whatever order its members were read in.
fn canonical(v: &Value) -> String {
    match v {
        Value::Array(items) => {
            let items: Vec<String> = items.iter().map(canonical).collect();
            format!("[{}]", items.join(","))
        }
        Value::Object(members) => {
            let sorted: BTreeMap<&String, &Value> = members.iter().collect();
            let members: Vec<String> = sorted
                .into_iter()
                .map(|(k, v)| format!("{}:{}", Value::String(k.clone()), canonical(v)))
                .collect();
            format!("{{{}}}", members.join(","))
        }
        other => other.to_string(),
    }
}

fn instant(us: i64) -> Result<DateTime<Utc>, Error> {
    DateTime::from_timestamp_micros(us)
        .ok_or_else(|| Error::Backend(format!("a record's time is out of range: {us}")))
}

// -------------------------------------------------------------------- a node

/// What a version of a node's record says.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct NodeContent {
    v: u8,
    #[serde(rename = "type")]
    node_type: String,
    /// `updated_by` and `updated_at` (microseconds).
    by: String,
    at: i64,
    /// `created_at` (microseconds).
    made: i64,
    attrs: Map<String, Value>,
    /// When an attribute took its value, where that is not `at`. One that is
    /// not among `attrs` was taken away then.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    set: BTreeMap<String, i64>,
}

/// Since when an attribute counts that a place wrote knowing nothing of the
/// agent's: from before any other.
pub(crate) const KNOWING_NOTHING: i64 = 0;
/// And one it wrote while what the agent has was still coming in: from after
/// those, and before any that was set by one who knew.
pub(crate) const WHILE_NEW: i64 = 1;

/// An attribute's value (`None`: taken away) and when it took it.
type Said<'a> = (i64, Option<&'a Value>);

/// Of two things said of one attribute, the later; at the same instant any
/// one, so long as every place takes the same.
fn later(a: &Said<'_>, b: &Said<'_>) -> Ordering {
    let text = |s: &Said<'_>| s.1.map(canonical);
    a.0.cmp(&b.0).then_with(|| text(a).cmp(&text(b)))
}

impl NodeContent {
    /// The node as given, each attribute taken to be set at its `updated_at`,
    /// which is never later than `now`: a node another place shows of a record
    /// is then never newer than the record.
    ///
    /// # Errors
    /// `InvalidArgument` for attributes that are no JSON object.
    pub(crate) fn of(node: &GraphNode, now: DateTime<Utc>) -> Result<Self, Error> {
        let Value::Object(attrs) = &node.attributes else {
            return Err(Error::InvalidArgument(
                "the attributes of a node the agent keeps are a JSON object".into(),
            ));
        };
        Ok(Self {
            v: FORM,
            node_type: node.node_type.clone(),
            by: node.updated_by.clone(),
            at: node.updated_at.min(now).timestamp_micros(),
            made: node.created_at.min(now).timestamp_micros(),
            attrs: attrs.clone(),
            set: BTreeMap::new(),
        })
    }

    /// The node as one that stands against nothing the agent says: each
    /// attribute it has counts from `early`, [`KNOWING_NOTHING`] or
    /// [`WHILE_NEW`].
    pub(crate) fn counting_from(mut self, early: i64) -> Self {
        self.set = self.attrs.keys().map(|n| (n.clone(), early)).collect();
        self
    }

    /// Since when the last of its attributes counts, where none was set by one
    /// who knew what the agent had.
    fn early(&self) -> Option<i64> {
        let since = |n| self.set.get(n).copied().unwrap_or(self.at);
        let last = self.attrs.keys().map(since).max()?;
        (last <= WHILE_NEW).then_some(last)
    }

    /// `None` for content of another form.
    pub(crate) fn decode(content: &[u8]) -> Option<Self> {
        from_json(content, |c: &Self| c.v)
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>, Error> {
        to_json(self)
    }

    /// The node it describes, at the graph's own `version`.
    pub(crate) fn node(
        &self,
        scope: GraphScope,
        node_id: &str,
        version: i32,
    ) -> Result<GraphNode, Error> {
        Ok(GraphNode {
            node_id: node_id.to_owned(),
            scope,
            node_type: self.node_type.clone(),
            attributes: Value::Object(self.attrs.clone()),
            version,
            updated_by: self.by.clone(),
            updated_at: instant(self.at)?,
            created_at: instant(self.made)?,
            signature: None,
            signing_key_id: None,
            signature_verified: false,
        })
    }

    /// Every attribute it says something of.
    fn names(&self) -> BTreeSet<&String> {
        self.attrs.keys().chain(self.set.keys()).collect()
    }

    fn said(&self, name: &str) -> Option<Said<'_>> {
        let value = self.attrs.get(name);
        match self.set.get(name) {
            Some(at) => Some((*at, value)),
            None => value.map(|v| (self.at, Some(v))),
        }
    }

    /// Put together from what is said of each attribute.
    fn with(&self, said: BTreeMap<String, (i64, Option<Value>)>) -> Self {
        let mut out = Self {
            attrs: Map::new(),
            set: BTreeMap::new(),
            ..self.clone()
        };
        for (name, (at, value)) in said {
            if at != out.at || value.is_none() {
                out.set.insert(name.clone(), at);
            }
            if let Some(v) = value {
                out.attrs.insert(name, v);
            }
        }
        out
    }

    /// Whether both describe the same node, whenever it was written.
    fn says_the_same(&self, other: &Self) -> bool {
        self.node_type == other.node_type && self.attrs == other.attrs
    }

    /// **The node as edited from `before`**: an attribute that differs was set
    /// now, one that is missing was taken away now, and the rest keeps its
    /// time. `before` itself where nothing differs.
    pub(crate) fn edited_from(&self, before: &Self) -> Self {
        if self.says_the_same(before) {
            return before.clone();
        }
        // This edit knew of everything said before, whatever its clock says.
        let after = |t: i64| self.at.max(t.saturating_add(1));
        let mut whole = self.clone();
        whole.at = after(before.at);
        whole.made = self.made.min(before.made);
        let names: BTreeSet<&String> = before.names().into_iter().chain(self.names()).collect();
        let mut said = BTreeMap::new();
        for name in names {
            let now = self.attrs.get(name);
            let entry = match before.said(name) {
                Some((at, value)) if value == now => (at, now.cloned()),
                Some((at, _)) => (after(at), now.cloned()),
                None => (whole.at, now.cloned()),
            };
            said.insert(name.clone(), entry);
        }
        whole.with(said)
    }

    /// **The node written without knowing of `other`**: of each attribute the
    /// later value stands. One both have the same counts from when `other`
    /// has it. `other` itself where nothing differs.
    pub(crate) fn beside(&self, other: &Self) -> Self {
        let mut mine = BTreeMap::new();
        for name in self.names() {
            let (mut at, value) = self.said(name).unwrap_or((self.at, None));
            if let Some((theirs, same)) = other.said(name) {
                if same == value {
                    at = theirs;
                }
            }
            mine.insert(name.clone(), (at, value.cloned()));
        }
        let both = merge(&[self.with(mine), other.clone()]);
        match both {
            Some(b) if b.says_the_same(other) => other.clone(),
            Some(b) => b,
            None => other.clone(),
        }
    }
}

/// **What several versions of a node come to**, in whatever order they are
/// given; `None` for none.
pub(crate) fn merge(versions: &[NodeContent]) -> Option<NodeContent> {
    // What it is, who wrote it and when, the last one says that counts.
    let rank = |v: &NodeContent| (v.early().unwrap_or(i64::MAX), v.at);
    let last = versions.iter().max_by(|a, b| {
        let same = || (&a.by, &a.node_type).cmp(&(&b.by, &b.node_type));
        rank(a).cmp(&rank(b)).then_with(same)
    })?;
    let mut whole = last.clone();
    whole.made = versions.iter().map(|v| v.made).min()?;
    let names: BTreeSet<&String> = versions.iter().flat_map(NodeContent::names).collect();
    let mut said = BTreeMap::new();
    for name in names {
        let latest = versions
            .iter()
            .filter_map(|v| v.said(name))
            .max_by(later)
            .map(|(at, value)| (at, value.cloned()));
        said.extend(latest.map(|s| (name.clone(), s)));
    }
    Some(whole.with(said))
}

// ------------------------------------------------------------------- an edge

/// What a version of an edge's record says.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct EdgeContent {
    v: u8,
    pub(crate) from: String,
    pub(crate) to: String,
    rel: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    weight: Option<f64>,
    attrs: Value,
    /// `created_at` (microseconds).
    made: i64,
}

impl EdgeContent {
    pub(crate) fn of(edge: &GraphEdge) -> Self {
        Self {
            v: FORM,
            from: edge.source_node_id.clone(),
            to: edge.target_node_id.clone(),
            rel: edge.relationship.clone(),
            weight: edge.weight,
            attrs: edge.attributes.clone(),
            made: edge.created_at.timestamp_micros(),
        }
    }

    /// `None` for content of another form.
    pub(crate) fn decode(content: &[u8]) -> Option<Self> {
        from_json(content, |c: &Self| c.v)
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>, Error> {
        to_json(self)
    }

    /// The edge it describes.
    pub(crate) fn edge(&self, scope: GraphScope, edge_id: &str) -> Result<GraphEdge, Error> {
        Ok(GraphEdge {
            edge_id: edge_id.to_owned(),
            source_node_id: self.from.clone(),
            target_node_id: self.to.clone(),
            scope,
            relationship: self.rel.clone(),
            weight: self.weight,
            attributes: self.attrs.clone(),
            created_at: instant(self.made)?,
        })
    }

    /// Of several versions the one that stands: the later, and at the same
    /// instant any one, so long as every place takes the same.
    pub(crate) fn latest(versions: Vec<Self>) -> Option<Self> {
        let key = |e: &Self| {
            let weight = e.weight.map(f64::to_bits);
            let words = [&e.from, &e.to, &e.rel].map(String::clone);
            (e.made, words, weight, canonical(&e.attrs))
        };
        versions.into_iter().max_by(|a, b| key(a).cmp(&key(b)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn at(us: i64) -> DateTime<Utc> {
        DateTime::from_timestamp_micros(us).expect("in range")
    }

    fn node(us: i64, by: &str, attributes: Value) -> GraphNode {
        GraphNode {
            node_id: "user/1".into(),
            scope: GraphScope::Local,
            node_type: "user".into(),
            attributes,
            version: 1,
            updated_by: by.into(),
            updated_at: at(us),
            created_at: at(us),
            signature: None,
            signing_key_id: None,
            signature_verified: false,
        }
    }

    fn content(us: i64, by: &str, attributes: Value) -> NodeContent {
        NodeContent::of(&node(us, by, attributes), at(1_000_000)).expect("a node's content")
    }

    fn attributes(c: &NodeContent) -> Value {
        Value::Object(c.attrs.clone())
    }

    fn round(c: &NodeContent) -> NodeContent {
        NodeContent::decode(&c.encode().expect("encodes")).expect("decodes")
    }

    #[test]
    fn a_name_says_what_it_is_about() {
        for item in [
            Item::Node(GraphScope::Local, "user/1".into()),
            Item::Node(GraphScope::Identity, "agent/identity".into()),
            Item::edge(GraphScope::Community, "a/b->c->KNOWS"),
        ] {
            assert_eq!(Item::of_name(&item.name()), Some(item));
        }
        for other in ["claim/wakeup", "graph/node/NOWHERE/x", "graph/path/LOCAL/x"] {
            assert_eq!(Item::of_name(other), None, "{other}");
        }
    }

    #[test]
    fn a_node_reads_back_as_it_was() {
        let c = content(10, "p", json!({"name": "Ada", "n": 1.50, "tags": ["a"]}));
        assert_eq!(round(&c), c);
        assert!(c.set.is_empty(), "one time for all takes no list of times");
        let n = c.node(GraphScope::Local, "user/1", 3).expect("a node");
        let mut given = node(10, "p", json!({"name": "Ada", "n": 1.50, "tags": ["a"]}));
        given.version = 3;
        assert_eq!(n, given);
    }

    #[test]
    fn a_time_ahead_of_the_clock_is_now() {
        let c = NodeContent::of(&node(90, "p", json!({})), at(50)).expect("content");
        assert_eq!((c.at, c.made), (50, 50));
    }

    #[test]
    fn an_edit_moves_only_what_it_changed() {
        let first = content(10, "p", json!({"a": 1, "b": 1, "c": 1}));
        let edit = content(20, "p", json!({"a": 1, "b": 2, "d": 1})).edited_from(&first);
        assert_eq!(attributes(&edit), json!({"a": 1, "b": 2, "d": 1}));
        let said = |n| edit.said(n).map(|s| s.0);
        assert_eq!(
            [said("a"), said("b"), said("c"), said("d")],
            [Some(10), Some(20), Some(20), Some(20)]
        );
        assert_eq!(edit.said("c").expect("said").1, None, "taken away");
        assert_eq!(round(&edit), edit);
        // Written again as it is, with another time: no new version.
        let again = content(30, "q", json!({"a": 1, "b": 2, "d": 1}));
        assert_eq!(again.edited_from(&edit), edit);
    }

    #[test]
    fn an_edit_by_a_slow_clock_still_counts_after_what_it_edited() {
        let first = content(100, "p", json!({"a": 1}));
        let edit = content(40, "p", json!({"a": 2})).edited_from(&first);
        assert_eq!(edit.said("a").map(|s| s.0), Some(101));
        for both in [[first.clone(), edit.clone()], [edit, first]] {
            assert_eq!(attributes(&merge(&both).expect("merged")), json!({"a": 2}));
        }
    }

    #[test]
    fn two_edits_of_one_node_both_stand() {
        let first = content(10, "p", json!({"a": 1, "b": 1, "gone": 1}));
        let one = content(20, "one", json!({"a": 2, "b": 1, "gone": 1})).edited_from(&first);
        let two = content(30, "two", json!({"a": 1, "b": 3})).edited_from(&first);
        let merged = merge(&[one.clone(), two.clone()]).expect("merged");
        assert_eq!(attributes(&merged), json!({"a": 2, "b": 3}));
        assert_eq!((merged.at, merged.by.as_str()), (30, "two"));
        assert_eq!(merge(&[two, one]), Some(merged.clone()), "in any order");
        assert_eq!(merge(std::slice::from_ref(&merged)), Some(merged));
    }

    #[test]
    fn a_tie_falls_the_same_way_everywhere() {
        let one = content(20, "x", json!({"a": {"p": 1, "q": 2}}));
        let two = content(20, "x", json!({"a": {"q": 3, "p": 1}}));
        let gone = content(20, "x", json!({})).edited_from(&content(5, "x", json!({"a": 0})));
        let all = [one, two, gone];
        let merged = merge(&all).expect("merged");
        assert_eq!(attributes(&merged), json!({"a": {"p": 1, "q": 3}}));
        let mut back = all.to_vec();
        back.reverse();
        assert_eq!(merge(&back), Some(merged));
    }

    /// What a place says that knew nothing of the agent's stands against
    /// nothing, however late it is: not what the node is, who wrote it or when
    /// either. What only it says is added.
    #[test]
    fn what_a_new_place_says_stands_against_nothing() {
        let agents = content(20, "agent", json!({"a": 1, "b": 1}));
        let later = |a| {
            let mut c = content(90, "setup", json!({"a": a, "c": a}));
            c.node_type = "concept".into();
            c
        };
        let nothing = later(8).counting_from(KNOWING_NOTHING);
        let while_new = later(9).counting_from(WHILE_NEW);
        let is = |of: &[NodeContent], attrs: Value, (at, by): (i64, &str)| {
            for of in [of.to_vec(), of.iter().rev().cloned().collect()] {
                let m = round(&merge(&of).expect("merged"));
                assert_eq!(attributes(&m), attrs);
                assert_eq!((m.at, m.by.as_str()), (at, by));
            }
        };
        let agents_own = json!({"a": 1, "b": 1, "c": 9});
        let all = [agents.clone(), nothing.clone(), while_new.clone()];
        is(&all, agents_own, (20, "agent"));
        let both_new = [while_new.clone(), nothing.clone()];
        is(&both_new, json!({"a": 9, "c": 9}), (90, "setup"));
        // Alone it is the node, as old as it was written.
        let alone = std::slice::from_ref(&nothing);
        is(alone, json!({"a": 8, "c": 8}), (90, "setup"));
        // An edit of it is one like any other, in what it changed.
        let edit = content(95, "one", json!({"a": 8, "c": 5})).edited_from(&nothing);
        is(
            &[agents, edit],
            json!({"a": 1, "b": 1, "c": 5}),
            (95, "one"),
        );
        // A node with nothing in it has nothing that is early.
        assert_eq!(content(90, "p", json!({})).early(), None);
    }

    #[test]
    fn a_node_that_was_never_a_record_joins_by_its_own_time() {
        let record = content(50, "p", json!({"a": 1, "b": 1}));
        // Older than the record: only what the record does not know is new.
        let older = content(20, "q", json!({"a": 0, "b": 1, "c": 1})).beside(&record);
        assert_eq!(attributes(&older), json!({"a": 1, "b": 1, "c": 1}));
        assert_eq!(older.said("c").map(|s| s.0), Some(20));
        // Newer: what differs is its own; what it lacks it never knew.
        let newer = content(80, "q", json!({"a": 2})).beside(&record);
        assert_eq!(attributes(&newer), json!({"a": 2, "b": 1}));
        assert_eq!(newer.said("b").map(|s| s.0), Some(50));
        // The same: nothing to write.
        for us in [20, 80] {
            let same = content(us, "q", json!({"a": 1, "b": 1}));
            assert_eq!(same.beside(&record), record);
        }
    }

    #[test]
    fn content_of_another_form_is_not_read() {
        let mut c = content(10, "p", json!({}));
        c.v = 2;
        assert_eq!(NodeContent::decode(&c.encode().expect("encodes")), None);
    }

    #[test]
    fn of_two_edges_the_later_stands() {
        let edge = |us, w| EdgeContent {
            v: FORM,
            from: "a".into(),
            to: "b".into(),
            rel: "KNOWS".into(),
            weight: Some(w),
            attrs: json!({}),
            made: us,
        };
        let latest = |v| EdgeContent::latest(v);
        assert_eq!(latest(vec![edge(2, 0.1), edge(1, 0.9)]), Some(edge(2, 0.1)));
        assert_eq!(latest(vec![edge(2, 0.9), edge(2, 0.1)]), Some(edge(2, 0.9)));
        assert_eq!(latest(vec![edge(2, 0.1), edge(2, 0.9)]), Some(edge(2, 0.9)));
        assert_eq!(latest(Vec::new()), None);
    }
}
