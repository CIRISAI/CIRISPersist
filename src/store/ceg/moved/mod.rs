//! **The tables of an SQLite store as facts of this one** (CIRISPersist#1389, step 4; `design/ceg-store/step4/FACTS.md`): for each table the functions that
//! make a line of it into the facts that this store's own doors would have written. They stand here, and not with the mover, because they use the encoders of
//! their parts: a second encoding of one thing would one day be another one.
//!
//! | file | tables |
//! |---|---|
//! | `blobs.rs` | blobs, manifests, streams, content keys, seals, the cache of file trees |
//! | `keys.rs` | the fold, keys and revocations, halts, answers to removal requests, peers and routes, two tables of the accord and of device lists |
//! | `erase.rs` | purges, tombstones, stubs |
//! | `agent.rs` | an agent's records and its graph, hard cases, dial hints, denied identities |
//! | `rows.rs` | under which rows a blob came, trust edges carried over an upgrade, proven voices |
//! | `tables.rs` | what a host keeps and is no statement: an agent's tasks, its secrets, certificates, .. |
//!
//! `both.rs` has what the tests of all parts use.
use crate::store::moving::facts::Table;

mod agent;
mod blobs;
mod erase;
mod keys;
mod rows;
mod tables;

#[cfg(test)]
pub(crate) mod both;

/// All of them, in the order in which they are moved: the content master first, for names are made with it.
pub(crate) const TABLES: [&[Table]; 6] = [
    blobs::TABLES,
    keys::TABLES,
    erase::TABLES,
    agent::TABLES,
    rows::TABLES,
    tables::TABLES,
];

/// The columns that no fact has, each with its table and its reason.
#[cfg(test)]
pub(crate) const LEFT_OUT: [&[(&str, &str, &str)]; 6] = [
    blobs::LEFT_OUT,
    keys::LEFT_OUT,
    erase::LEFT_OUT,
    agent::LEFT_OUT,
    rows::LEFT_OUT,
    tables::LEFT_OUT,
];
