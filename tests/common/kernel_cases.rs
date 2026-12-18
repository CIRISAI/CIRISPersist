//! The Kernel's minted cases (`tests/vectors/kernel_cases/`, the form
//! `ciris-verify-minted-cases/1` that Verify mints from the Kernel's
//! `ciris-kernel-cases/1`), loaded for the model-world harness, and the
//! Kernel's question functions mapped to persist's reads.
//!
//! The case loading and the question map are `tests/ask_seats.rs`'s, which
//! answers the same cases over rows put without the door.

#![allow(dead_code)]

use ciris_persist::ask::audience::{owned_nodes, AudienceError, OWNERSHIP_PREFIX};
use ciris_persist::ask::rows::{decode_statement, rows_about_in_family};
use ciris_persist::ask::seats::{
    concluded_room, owner_reading, person_at, person_keys, row_concluded, AskError, Reader,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::FederationDirectory;
use ciris_persist::present::k5::seat::Obj;
use ciris_verify_core::edition2::identity_ref;
use ciris_verify_core::namespace_match::family_id;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

pub fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors")
}

pub fn load_in(dir: &str, name: &str) -> Value {
    let p = root().join(dir).join(name);
    serde_json::from_slice(&std::fs::read(&p).unwrap_or_else(|e| panic!("{p:?}: {e}")))
        .unwrap_or_else(|e| panic!("{p:?}: {e}"))
}

fn hex32(s: &str) -> [u8; 32] {
    let v = hex::decode(s).unwrap_or_else(|e| panic!("hex {s}: {e}"));
    v.try_into().unwrap_or_else(|_| panic!("not 32 bytes: {s}"))
}

/// One statement of a case, in mint order.
pub struct Stmt {
    pub label: String,
    pub bytes: Vec<u8>,
    pub statement_id: [u8; 32],
    /// `None` for a signed object (a bundle), which is no row.
    pub row_id: Option<RowId>,
}

/// One minted case.
pub struct Case {
    pub id: String,
    pub source: String,
    pub stmts: Vec<Stmt>,
    /// Row labels (`names`) to row ids; objects are not rows and are left out.
    pub names: BTreeMap<String, RowId>,
    /// Key names to their identity references, read off the statements.
    pub key_ref: BTreeMap<String, String>,
    pub questions: Vec<Value>,
    /// The case's own arrival orders, each a list of statement labels: the
    /// minted `delivery_order` where there is one. Empty: the harness picks.
    pub orders: Vec<Vec<String>>,
}

impl Case {
    pub fn name_of(&self, key: &str) -> String {
        self.key_ref
            .iter()
            .find(|(_, r)| r.as_str() == key)
            .map_or_else(|| key.to_owned(), |(n, _)| n.clone())
    }
    pub fn key(&self, name: &str) -> String {
        self.key_ref
            .get(name)
            .unwrap_or_else(|| panic!("{}: no key named {name}", self.id))
            .clone()
    }
    pub fn row(&self, label: &str) -> RowId {
        *self
            .names
            .get(label)
            .unwrap_or_else(|| panic!("{}: no row labelled {label}", self.id))
    }
}

/// The cases of one minted file, with its pools.
pub fn cases_of(file: &str) -> Vec<Case> {
    let index = load_in("kernel_cases", file);
    let mut pools: BTreeMap<String, String> = BTreeMap::new();
    for f in index["pools"].as_array().expect("pools") {
        for (k, v) in load_in("kernel_cases", f.as_str().unwrap())
            .as_object()
            .expect("pool object")
        {
            pools.insert(k.clone(), v.as_str().expect("hex").to_owned());
        }
    }
    index["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .map(|c| {
            let mut seen = BTreeSet::new();
            let mut stmts = Vec::new();
            let mut key_ref = BTreeMap::new();
            for s in c["statements"].as_array().expect("statements") {
                let pool_key = s["statement"].as_str().expect("pool key");
                let bytes = hex::decode(pools.get(pool_key).expect("pooled")).expect("hex");
                let statement_id = hex32(s["statement_id_hex"].as_str().unwrap());
                if !seen.insert(statement_id) {
                    continue; // one statement given twice is one voice
                }
                let row_id = s["row_id_hex"].as_str().map(|h| RowId(hex32(h)));
                if row_id.is_some() {
                    let a = decode_statement(&bytes).expect("decode");
                    if let Some(k) = s["key"].as_str() {
                        key_ref
                            .entry(k.to_owned())
                            .or_insert_with(|| identity_ref(&a.kid));
                    }
                }
                stmts.push(Stmt {
                    label: s["label"].as_str().unwrap().to_owned(),
                    bytes,
                    statement_id,
                    row_id,
                });
            }
            let names = c["names"]
                .as_object()
                .expect("names")
                .iter()
                .filter_map(|(l, v)| Some((l.clone(), RowId(hex32(v["row_id_hex"].as_str()?)))))
                .collect();
            let orders = c["delivery_order"]
                .as_array()
                .map(|o| {
                    vec![o
                        .iter()
                        .map(|l| l.as_str().expect("a label").to_owned())
                        .collect()]
                })
                .unwrap_or_default();
            Case {
                id: c["id"].as_str().unwrap().to_owned(),
                source: c["source"]["case"].as_str().unwrap_or_default().to_owned(),
                stmts,
                names,
                key_ref,
                questions: c["questions"].as_array().expect("questions").clone(),
                orders,
            }
        })
        .collect()
}

/// What a question got.
pub enum Outcome {
    Answer(Value),
    Refused(AskError),
    Unsupported(String),
}

/// The wire families of a change of a person's device list (a self-roster
/// change: a device added, a device removed).
const LIST_CHANGE_FAMILIES: [&str; 2] = ["identity:occurrence", "identity:occurrence_revocation"];

/// Whether the row `row` of `c` is a change of a device list.
pub fn is_list_change(c: &Case, row: &RowId) -> bool {
    c.stmts.iter().any(|st| {
        st.row_id.as_ref() == Some(row)
            && decode_statement(&st.bytes)
                .is_ok_and(|a| LIST_CHANGE_FAMILIES.contains(&a.family.as_str()))
    })
}

fn names_array(c: &Case, keys: impl IntoIterator<Item = String>) -> Value {
    let mut v: Vec<String> = keys.into_iter().map(|k| c.name_of(&k)).collect();
    v.sort();
    Value::Array(v.into_iter().map(Value::String).collect())
}

/// Ask question `q` of `d`: the Kernel function it names, as persist reads it.
pub async fn ask(d: &dyn FederationDirectory, c: &Case, q: &Value) -> Outcome {
    let f = q["fn"].as_str().unwrap_or_default();
    let subject = &q["subject"];
    let key = || c.key(subject["key"].as_str().expect("a key subject"));
    let obj_row = || c.row(subject["obj"]["label"].as_str().expect("an obj subject"));
    let row_label = || c.row(subject["label"].as_str().expect("a row subject"));
    macro_rules! tried {
        ($e:expr) => {
            match $e.await {
                Ok(v) => v,
                Err(e) => return Outcome::Refused(AskError::from(e)),
            }
        };
    }
    match f {
        "seat::person_keys" => {
            let ks = tried!(person_keys(d, &key()));
            Outcome::Answer(names_array(c, ks))
        }
        "seat::person_at" => {
            let at = c.row(q["args"]["at"]["label"].as_str().expect("an at row"));
            let got = tried!(person_at(d, &key(), &at));
            Outcome::Answer(match got {
                Some(Obj::Key(k)) => Value::String(c.name_of(&k)),
                Some(Obj::Row(_)) => Value::String("a row object".into()),
                None => Value::Null,
            })
        }
        "seat::conclude" | "layers::conclude" => {
            // `row_concluded` answers `seat::stands` (concluded, a counted
            // change's count landed, the group not void). The two differ on a
            // counted change of a device list, so that question is not asked
            // here: it fails as unmapped.
            let row = row_label();
            if is_list_change(c, &row) {
                return Outcome::Unsupported(format!("{f} of a device-list change"));
            }
            Outcome::Answer(Value::Bool(tried!(row_concluded(d, &row))))
        }
        "seat::Seats::owner" => {
            // The live owner (revocations read), over the node's ownership
            // bindings. The product read also drops in-room bindings
            // (crate-private `not_by_room_keys`); no case holds one.
            let node = key();
            let ids = tried!(rows_about_in_family(d, &family_id(OWNERSHIP_PREFIX), &node));
            let r = tried!(owner_reading(d, &node, &ids, Reader::Everyone));
            Outcome::Answer(
                r.owner
                    .map_or(Value::Null, |k| Value::String(c.name_of(&k))),
            )
        }
        "seat::nodes_of" => match owned_nodes(d, &key()).await {
            Ok(v) => Outcome::Answer(names_array(c, v.into_iter().map(|n| n.node))),
            Err(AudienceError::Seats(e)) => Outcome::Refused(*e),
            Err(AudienceError::Waiting { lacks }) => Outcome::Refused(AskError::Waiting {
                lacks,
                not_presentable: Vec::new(),
            }),
            Err(e) => Outcome::Unsupported(format!("seat::nodes_of: {e}")),
        },
        "seat::Seats::roster" => {
            let cr = tried!(concluded_room(d, &obj_row().0));
            Outcome::Answer(names_array(c, cr.roster().iter().cloned()))
        }
        "seat::Seats::stands" => {
            let cr = tried!(concluded_room(d, &obj_row().0));
            let obj = Obj::Row(obj_row());
            let scope = subject["scope"].as_str().expect("a scope");
            let k = key();
            Outcome::Answer(Value::Bool(cr.read(|s, _| s.stands(&k, scope, &obj, None))))
        }
        "seat::Seats::holders" => {
            let cr = tried!(concluded_room(d, &obj_row().0));
            let obj = Obj::Row(obj_row());
            let scope = subject["scope"].as_str().expect("a scope");
            Outcome::Answer(names_array(c, cr.read(|s, _| s.holders(scope, &obj, None))))
        }
        "seat::Seats::dissolved" => {
            let cr = tried!(concluded_room(d, &obj_row().0));
            let obj = Obj::Row(obj_row());
            Outcome::Answer(Value::Bool(cr.read(|s, _| s.dissolved(&obj))))
        }
        other => Outcome::Unsupported(other.to_owned()),
    }
}

/// An answer with its sets sorted.
pub fn norm(v: &Value) -> Value {
    match v {
        Value::Array(a) => {
            let mut s: Vec<String> = a
                .iter()
                .map(|x| x.as_str().unwrap_or("?").to_owned())
                .collect();
            s.sort();
            Value::Array(s.into_iter().map(Value::String).collect())
        }
        o => o.clone(),
    }
}

/// A duty-seat question in a case that confers duties by an authored
/// `self:delegates_to`, which persist's seat lane does not present (see
/// `tests/ask_seats.rs`): such a question is not asked.
pub fn duty_scope_under_delegation(c: &Case, q: &Value) -> bool {
    let s = q["subject"]["scope"].as_str().unwrap_or_default();
    let duty = matches!(s, "moderate" | "review" | "duty" | "slash" | "takedown")
        || s.starts_with("infra");
    duty && c.stmts.iter().any(|st| {
        st.row_id.is_some()
            && decode_statement(&st.bytes).is_ok_and(|a| a.family == "self:delegates_to")
    })
}
