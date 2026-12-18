//! v62.0.5 — **a per-call PyO3 view never refuses for the node seat.**
//!
//! CIRISServer's split home: the agent's Python `Engine` opens and registers
//! "agent"; the node then splits off (`try_split_node_engine`) and takes the
//! seat and registers "node". Every later call through the agent `Engine`
//! builds a fresh view ([`shared_view`](super::shared_view)); when that view
//! ran the open constructor's seat claim, the agent's second
//! `register_self_federation_key("agent")` (the 365-day renewal) and every
//! other call were refused `node_key_conflict`. The claim belongs to opening.
//!
//! Sqlite and postgres. The Rust-side `try_from_shared_with_local` still
//! refuses the agent key after the split (`tests/node_seat_and_retired_key_door.rs`
//! step 7).

use super::PyEngine;
use crate::ask::admit::identity_types_of;
use crate::federation::tier_ingest::test_support as ts;
use ciris_keyring::{MlDsa65SoftwareSigner, PqcSigner};
use pyo3::prelude::*;
use std::sync::Arc;

fn open_from_python(dsn: &str, alias: &str, dir: &std::path::Path) -> PyEngine {
    let seed = ts::seed_for(alias);
    let ed = dir.join("ed.seed");
    let pqc = dir.join("pqc.seed");
    std::fs::write(&ed, seed).unwrap();
    std::fs::write(&pqc, seed).unwrap();
    Python::initialize();
    Python::attach(|py| {
        PyEngine::new(
            py,
            dsn,
            alias,
            None,
            Some(alias.to_owned()),
            Some(ed.display().to_string()),
            Some(alias.to_owned()),
            Some(pqc.display().to_string()),
            None,
            None,
            false,
            false,
            None,
            None,
            None,
            None,
        )
    })
    .expect("the Python open")
}

fn node_signer() -> Arc<crate::signing::LocalSigner> {
    let pq = MlDsa65SoftwareSigner::from_seed_bytes(&[0xB2; 32], "seat-view-node-mldsa")
        .expect("ml-dsa seed");
    Arc::new(crate::signing::LocalSigner::from_parts(
        ed25519_dalek::SigningKey::from_bytes(&[0x62; 32]),
        "seat-view-node".to_owned(),
        Some(Arc::new(pq) as Arc<dyn PqcSigner>),
        Some("seat-view-node-mldsa".to_owned()),
    ))
}

fn seat(e: &PyEngine) -> Option<String> {
    use crate::federation::FederationDirectory as _;
    crate::Engine::view_of_opened(
        e.engine_dispatch(),
        e.signer.clone(),
        e.local_signer.clone(),
    )
    .federation_directory()
    .node_key_id()
}

fn the_agent_engine_survives_the_node_taking_the_seat(dsn: &str, who: &str) {
    let dir = tempfile::tempdir().unwrap();
    let alias = format!("sv{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    let agent = open_from_python(dsn, &alias, dir.path());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let agent_ref = rt.block_on(agent.local_signer.as_ref().unwrap().federation_id());
    let node = node_signer();
    let node_ref = rt.block_on(node.federation_id());

    Python::attach(|py| {
        // 1: the agent registers "agent".
        let first = agent
            .register_self_federation_key(py, "agent", None, None)
            .unwrap_or_else(|e| panic!("{who} 1: {e}"));

        // 2: the node splits off (an engine over the agent's backend) and
        // takes the seat; it registers "node".
        let view = crate::Engine::view_of_opened(
            agent.engine_dispatch(),
            agent.signer.clone(),
            agent.local_signer.clone(),
        );
        let node_engine = view
            .try_split_node_engine(node.clone())
            .unwrap_or_else(|e| panic!("{who} 2: {e}"));
        rt.block_on(node_engine.register_self_federation_key("node", None, None))
            .unwrap_or_else(|e| panic!("{who} 2: node registers: {e}"));
        assert_eq!(seat(&agent).as_deref(), Some(node_ref.as_str()), "{who} 2");

        // 3: the agent Engine registers "agent" AGAIN: the same identity ref,
        // no node_key_conflict.
        let again = agent
            .register_self_federation_key(py, "agent", None, None)
            .unwrap_or_else(|e| panic!("{who} 3: the renewal was refused: {e}"));
        assert_eq!(again, first, "{who} 3: the same identity ref");

        // 3b: `local_derived_key_id` (the Agent's boot and setup/complete
        // call) answers the agent's OWN identity ref, not the node's, and
        // does not raise.
        let derived = agent
            .local_derived_key_id(py)
            .unwrap_or_else(|e| panic!("{who} 3b: local_derived_key_id raised: {e}"));
        assert_eq!(derived, agent_ref, "{who} 3b: the agent's own ref");
        assert_ne!(derived, node_ref, "{who} 3b: not the node's");

        // 4: one more ordinary call through the agent Engine.
        agent
            .local_derived_key_id(py)
            .unwrap_or_else(|e| panic!("{who} 4: an ordinary call was refused: {e}"));
    });

    // The seat is still the node's; two own key records, no second type.
    assert_eq!(
        seat(&agent).as_deref(),
        Some(node_ref.as_str()),
        "{who} seat"
    );
    let d = crate::Engine::view_of_opened(
        agent.engine_dispatch(),
        agent.signer.clone(),
        agent.local_signer.clone(),
    )
    .federation_directory();
    assert_eq!(
        rt.block_on(identity_types_of(d.as_ref(), &agent_ref))
            .unwrap(),
        Some(vec!["agent".to_owned()]),
        "{who}: the agent key is one record, one type"
    );
    assert_eq!(
        rt.block_on(identity_types_of(d.as_ref(), &node_ref))
            .unwrap(),
        Some(vec!["node".to_owned()]),
        "{who}: the node key is one record, one type"
    );
}

#[cfg(feature = "sqlite")]
#[test]
fn the_agent_engine_survives_the_node_seat_sqlite() {
    let dir = tempfile::tempdir().unwrap();
    let dsn = format!("sqlite:///{}", dir.path().join("node.db").display());
    the_agent_engine_survives_the_node_taking_the_seat(&dsn, "sqlite");
}

#[cfg(feature = "postgres")]
#[test]
fn the_agent_engine_survives_the_node_seat_postgres() {
    let Some(dsn) = crate::test_pg::isolated_dsn() else {
        eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    the_agent_engine_survives_the_node_taking_the_seat(&dsn, "postgres");
    eprintln!("node_seat_view postgres: RAN");
}

/// The node key the backend holds right after the Python open, read off the
/// backend itself (a per-call view would fill an empty seat and hide the
/// constructor's own answer).
fn held_after_open(e: &PyEngine) -> Option<String> {
    use crate::federation::FederationDirectory as _;
    match e.engine_dispatch() {
        #[cfg(feature = "postgres")]
        crate::engine::BackendDispatch::Postgres(b) => b.node_key_id(),
        #[cfg(feature = "sqlite")]
        crate::engine::BackendDispatch::Sqlite(b) => b.node_key_id(),
    }
}

fn the_python_open_tells_the_backend_the_identity_ref(dsn: &str, who: &str) {
    let dir = tempfile::tempdir().unwrap();
    let alias = format!("id{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    let agent = open_from_python(dsn, &alias, dir.path());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let local = agent.local_signer.as_ref().expect("a composite signer");
    let derived = rt.block_on(local.federation_id());
    let held = held_after_open(&agent).unwrap_or_else(|| panic!("{who}: the open set no key"));
    assert!(
        ciris_verify_core::edition2::is_identity_ref(&held),
        "{who}: the backend's node key is an identity-ref: {held}"
    );
    assert_eq!(held, derived, "{who}: the signer's federation_id");
    // What `Engine::local_derived_key_id` answers for the same signer.
    let engine = crate::Engine::view_of_opened(
        agent.engine_dispatch(),
        agent.signer.clone(),
        agent.local_signer.clone(),
    );
    assert_eq!(
        rt.block_on(engine.local_derived_key_id()).unwrap(),
        held,
        "{who}: local_derived_key_id"
    );
}

#[cfg(feature = "sqlite")]
#[test]
fn the_python_open_sets_the_identity_ref_sqlite() {
    let dir = tempfile::tempdir().unwrap();
    let dsn = format!("sqlite:///{}", dir.path().join("node.db").display());
    the_python_open_tells_the_backend_the_identity_ref(&dsn, "sqlite");
}

#[cfg(feature = "postgres")]
#[test]
fn the_python_open_sets_the_identity_ref_postgres() {
    let Some(dsn) = crate::test_pg::isolated_dsn() else {
        eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    the_python_open_tells_the_backend_the_identity_ref(&dsn, "postgres");
}
