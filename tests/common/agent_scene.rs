//! Shared scene for the tests of an agent that runs in several places: `p`
//! owns the nodes `n1` and `n2` and the agent `a`; `a2` is a further key of the
//! agent, on the second node; `d` is a further device of `p`; `q` is another
//! person, with the node `z`. Each has its own store and its own key.

#![allow(dead_code)]

use super::erase_scene::*;
use ciris_persist::ask::agent_keys::{add, end, NewAgentKey};
use ciris_persist::ask::audience::{may_receive, MayReceive};
use ciris_persist::ask::claims::{live_config, ClaimState, ConfigLive};
use ciris_persist::ask::occurrence_plan::{OwedScope, PlanError};
use ciris_persist::ask::party::{bound_identity, seating_cites};
use ciris_persist::ask::produce::{
    config_set_citing, further_voice, owner_binding, owner_binding_of_agent, BindingScope,
    ClaimScope, ConfigSet, Pen,
};
use ciris_persist::ask::rows::{load_row, Loaded};
use ciris_persist::ask::seats::AskError;
use ciris_persist::federation::edition2::emit::Draft;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::{BackendDispatch, Engine};
use ciris_verify_core::cde::Value;
use std::collections::BTreeSet;

pub const M: &str = "sqlite::memory:";

/// When the owner's bindings are made, and when a further key is added.
pub const BOUND: u64 = 500;
pub const ADDED: u64 = 2_000;

pub struct World {
    pub p: Person,
    pub d: Person,
    pub q: Person,
    pub n1: Person,
    pub n2: Person,
    pub z: Person,
    pub a: Person,
    pub a2: Person,
}

pub async fn world() -> World {
    world_on([M, M]).await
}

/// [`world`], the agent's two keys each on the store named.
pub async fn world_on([a, a2]: [&str; 2]) -> World {
    World {
        p: person(0x11, M).await,
        d: person(0x18, M).await,
        q: person(0x12, M).await,
        n1: typed_person(0x13, M, "node").await,
        n2: typed_person(0x14, M, "node").await,
        z: typed_person(0x15, M, "node").await,
        a: typed_person(0x16, a, "agent").await,
        a2: typed_person(0x17, a2, "agent").await,
    }
}

pub fn id_of(statement: &[u8]) -> RowId {
    RowId::of_statement(statement).expect("a row statement")
}

/// The pen of `by`'s key, signing as `identity`.
pub fn as_identity(by: &Person, identity: &Person) -> Pen {
    pen_of(by, identity)
}

pub async fn hold(store: &Engine, statements: &[Vec<u8>]) {
    for st in statements {
        store
            .put_edition2_statement(st, None)
            .await
            .expect("the door keeps it");
    }
}

pub async fn sign(by: &Person, d: &Draft) -> Vec<u8> {
    by.engine.sign_draft(d).await.expect("signs")
}

/// `st` with the voice of `by`'s own key added.
pub async fn also_by(by: &Person, st: &[u8]) -> Vec<u8> {
    sign(by, &further_voice(st, &by.pen).expect("voice")).await
}

/// The owner binding of `node` by `owner`, both voices, the owner's first.
pub async fn owns(owner: &Person, node: &Person, at: BindingScope<'_>, ts: u64) -> Vec<Vec<u8>> {
    let scopes = ["infra:serve".to_owned()];
    let d = owner_binding(&owner.pen, &node.pen.iss, &scopes, &at, ts).expect("binding");
    both_voices(owner, node, &d).await
}

async fn both_voices(owner: &Person, bound: &Person, d: &Draft) -> Vec<Vec<u8>> {
    let by_owner = sign(owner, d).await;
    let by_bound = also_by(bound, &by_owner).await;
    vec![by_owner, by_bound]
}

tokio::task_local! {
    static THE_AGENTS_LEAF: bool;
}

/// The scene with every agent bound by the leaf of its own (CC 2.6.1.4), which hosts write some day. The
/// other scenes have the node's leaf, as every agent has until now: it goes on standing. With
/// `THE_AGENTS_LEAF=1` in the environment all of them have the agent's.
pub async fn with_the_agents_leaf<F: std::future::Future>(scene: F) -> F::Output {
    THE_AGENTS_LEAF.scope(true, scene).await
}

/// The owner binding of `agent` by `owner`, as [`owns`].
pub async fn owns_agent(
    owner: &Person,
    agent: &Person,
    at: BindingScope<'_>,
    ts: u64,
) -> Vec<Vec<u8>> {
    let asked = || std::env::var_os("THE_AGENTS_LEAF").is_some();
    if !THE_AGENTS_LEAF
        .try_with(|is| *is)
        .unwrap_or_else(|_| asked())
    {
        return owns(owner, agent, at, ts).await;
    }
    let d = owner_binding_of_agent(&owner.pen, &agent.pen.iss, &at, ts).expect("binding");
    both_voices(owner, agent, &d).await
}

/// The store `of` runs over.
pub fn sqlite(of: &Engine) -> &std::sync::Arc<ciris_persist::store::sqlite::SqliteBackend> {
    match of.backend() {
        BackendDispatch::Sqlite(store) => store,
        #[allow(unreachable_patterns)]
        _ => panic!("a sqlite store"),
    }
}

/// The content keys of the store `of` runs over, `(x25519, ml_kem_768)`.
pub async fn content_keys(of: &Engine) -> (Vec<u8>, Vec<u8>) {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    use ciris_persist::federation::BlobStorage;
    let keys = match of.backend() {
        BackendDispatch::Sqlite(store) => store.load_or_init_content_kem_identity().await,
        #[cfg(feature = "ceg")]
        BackendDispatch::Ceg(store) => store.load_or_init_content_kem_identity().await,
        #[cfg(feature = "postgres")]
        BackendDispatch::Postgres(store) => store.load_or_init_content_kem_identity().await,
    };
    let keys = keys.expect("content keys");
    (
        B64.decode(keys.x25519_pubkey_b64).expect("base64"),
        B64.decode(keys.ml_kem_768_pubkey_b64).expect("base64"),
    )
}

/// The row by which `pen` (`by`'s key) adds `key` to `agent` at `at`, over what
/// `store` holds: the added key's own statement and the owner's, in that order.
pub async fn add_key(
    store: &Engine,
    by: (&Person, &Pen),
    agent: &Person,
    key: &Person,
    at: &OwedScope,
    ts: u64,
) -> Result<Vec<Vec<u8>>, PlanError> {
    add_key_with(store, by, agent, key, at, ts, None).await
}

/// [`add_key`], stating the content keys of the store the key lives in.
pub async fn add_key_with(
    store: &Engine,
    (by, pen): (&Person, &Pen),
    agent: &Person,
    key: &Person,
    at: &OwedScope,
    ts: u64,
    content: Option<&(Vec<u8>, Vec<u8>)>,
) -> Result<Vec<Vec<u8>>, PlanError> {
    let dir = store.federation_directory();
    let draft = add(
        dir.as_ref(),
        pen,
        &NewAgentKey {
            agent: &agent.pen.iss,
            key: &key.pen.iss,
            at,
            asserted_at_ms: ts,
            valid_until_ms: None,
            encryption_pubkeys: content.map(|(x, m)| (x.as_slice(), m.as_slice())),
        },
    )
    .await?;
    let by_owner = sign(by, &draft).await;
    Ok(vec![also_by(key, &by_owner).await, by_owner])
}

/// The rows by which `pen` (`by`'s key) ends `key` as a key of `agent`, over
/// what `store` holds.
pub async fn end_key(
    store: &Engine,
    (by, pen): (&Person, &Pen),
    agent: &Person,
    key: &Person,
    ts: u64,
) -> Result<Vec<Vec<u8>>, PlanError> {
    end_key_trusting(store, (by, pen), agent, key, None, ts).await
}

/// [`end_key`] with the rows of the key `by` still stands by.
#[allow(dead_code)]
pub async fn end_key_trusting(
    store: &Engine,
    (by, pen): (&Person, &Pen),
    agent: &Person,
    key: &Person,
    trusted: Option<&[RowId]>,
    ts: u64,
) -> Result<Vec<Vec<u8>>, PlanError> {
    let dir = store.federation_directory();
    let (agent, key) = (&agent.pen.iss, &key.pen.iss);
    let mut out = Vec::new();
    for d in end(dir.as_ref(), pen, agent, key, trusted, ts).await? {
        out.push(sign(by, &d).await);
    }
    Ok(out)
}

/// The text a refused plan gives.
pub fn why<T>(r: Result<T, PlanError>) -> String {
    match r {
        Ok(_) => "it was written".into(),
        Err(e) => format!("{e:?}"),
    }
}

impl World {
    /// The key records and the owners' bindings of their nodes. The agent's
    /// further key has a record and no binding of its own.
    pub async fn records(&self) -> Vec<Vec<u8>> {
        let mut out: Vec<Vec<u8>> = [
            &self.p, &self.q, &self.n1, &self.n2, &self.z, &self.a, &self.a2,
        ]
        .iter()
        .map(|w| w.record.clone())
        .collect();
        out.extend(owns(&self.p, &self.n1, BindingScope::Federation, BOUND).await);
        out.extend(owns(&self.p, &self.n2, BindingScope::Federation, BOUND).await);
        out.extend(owns(&self.q, &self.z, BindingScope::Federation, BOUND).await);
        out
    }

    /// The owner binding of the agent.
    pub async fn agent_bound(&self) -> Vec<Vec<u8>> {
        owns_agent(&self.p, &self.a, BindingScope::SelfScope, BOUND).await
    }

    /// `store` with the records and the binding of the agent.
    pub async fn settle(&self, store: &Engine) {
        hold(store, &self.records().await).await;
        hold(store, &self.agent_bound().await).await;
    }

    /// The occurrence by which the owner's first key adds `a2`, over what
    /// `store` holds.
    pub async fn added(&self, store: &Engine) -> Vec<Vec<u8>> {
        add_key(
            store,
            (&self.p, &self.p.pen),
            &self.a,
            &self.a2,
            &OwedScope::SelfScope,
            ADDED,
        )
        .await
        .expect("the owner adds the key")
    }

    /// A setting of the agent by `by`'s key, over what `store` holds.
    pub async fn sets(&self, store: &Engine, by: &Person, key: &str, ts: u64) -> Vec<u8> {
        self.replaces(store, by, key, None, ts).await
    }

    /// [`World::sets`] over the agent's earlier setting `earlier`.
    pub async fn replaces(
        &self,
        store: &Engine,
        by: &Person,
        key: &str,
        earlier: Option<&[u8]>,
        ts: u64,
    ) -> Vec<u8> {
        let pen = as_identity(by, &self.a);
        let dir = store.federation_directory();
        let on = seating_cites(dir.as_ref(), &pen)
            .await
            .expect("what the key stands on");
        config_on(by, &pen, key, earlier, &on, ts).await
    }
}

/// `config:{key}` of `pen.iss` about itself, at `self`, citing `on`.
pub async fn config_on(
    by: &Person,
    pen: &Pen,
    key: &str,
    earlier: Option<&[u8]>,
    on: &[RowId],
    ts: u64,
) -> Vec<u8> {
    let v = Value::Map(vec![(Value::Text("at".into()), Value::Uint(ts))]);
    let on: Vec<[u8; 32]> = on.iter().map(|r| r.0).collect();
    let d = config_set_citing(
        pen,
        &ConfigSet {
            node: &pen.iss,
            key,
            value: &v,
            scope: ClaimScope::SelfCollective,
            head: None,
            replaces: earlier,
            asserted_at_ms: ts,
        },
        &on,
    )
    .expect("config draft");
    sign(by, &d).await
}

/// What a store answers for one setting of an agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Set {
    Nothing,
    InForce(RowId),
    /// No one row is in force: the rows that stand beside each other.
    Beside(Vec<RowId>),
    /// A row the answer needs is not held or not proven.
    Waits,
}

pub async fn setting(store: &Engine, agent: &Person, key: &str) -> Set {
    let d = store.federation_directory();
    let live = match live_config(d.as_ref(), &agent.pen.iss).await {
        Ok(live) => live,
        Err(AskError::Waiting { .. }) => return Set::Waits,
        Err(e) => panic!("live config: {e:?}"),
    };
    match live.live.get(key) {
        None | Some(ConfigLive::Unset) => Set::Nothing,
        Some(ConfigLive::InForce { row, .. }) => Set::InForce(*row),
        Some(ConfigLive::Undecided(claims)) => {
            let mut rows: Vec<RowId> = Vec::new();
            for c in claims {
                match &c.state {
                    ClaimState::Stands(r) => rows.push(*r),
                    ClaimState::Split(r) => rows.extend(r),
                    ClaimState::Ended(_) => {}
                }
            }
            rows.sort_unstable();
            Set::Beside(rows)
        }
    }
}

pub async fn is_read(store: &Engine, statement: &[u8]) -> bool {
    let d = store.federation_directory();
    matches!(
        load_row(d.as_ref(), &id_of(statement)).await.expect("load"),
        Loaded::Row(_)
    )
}

pub async fn served(store: &Engine, row: &RowId, peer: &Person) -> MayReceive {
    let d = store.federation_directory();
    may_receive(d.as_ref(), row, &peer.pen.iss)
        .await
        .expect("may_receive")
}

/// The identity a store has `key` signing as; `None` for a key that is itself.
pub async fn signs_as(store: &Engine, key: &Person) -> Option<String> {
    let d = store.federation_directory();
    bound_identity(d.as_ref(), &key.pen.iss)
        .await
        .expect("bound identity")
}

/// A place an agent runs in: a store, and the owner's node it is on.
#[derive(Clone, Copy)]
pub struct Place<'a> {
    pub store: &'a Engine,
    pub node: &'a Person,
}

/// The way between two places: the statements that crossed, each way. A new
/// one offers everything again.
#[derive(Default)]
pub struct Wire([BTreeSet<[u8; 32]>; 2]);

impl Wire {
    /// How many statements have crossed, there or back.
    #[allow(dead_code)] // not every test that has this file asks
    pub fn crossed(&self) -> usize {
        self.0[0].union(&self.0[1]).count()
    }

    /// Offer what each place holds to the other, as the transport does, until
    /// nothing more crosses.
    pub async fn meet(&mut self, one: Place<'_>, two: Place<'_>) {
        for _ in 0..8 {
            let there = send(one, two, &mut self.0[0]).await;
            let back = send(two, one, &mut self.0[1]).await;
            if !there && !back {
                return;
            }
        }
        panic!("the two stores do not settle");
    }
}

/// Every statement of `from` that has not `crossed` and that `to` is served,
/// put into its store by the door a peer's rows come through. Whether there
/// was any.
async fn send(from: Place<'_>, to: Place<'_>, crossed: &mut BTreeSet<[u8; 32]>) -> bool {
    use ciris_persist::federation::edition2::ingest::ReplicatedStatementOutcome;
    let dir = from.store.federation_directory();
    let (mut cur, mut any) = (None, false);
    loop {
        let page = dir
            .edition2_statements_since(cur.as_ref(), 500)
            .await
            .expect("page");
        let Some(last) = page.last() else { return any };
        cur = Some(last.cursor);
        for s in &page {
            let id = s.cursor.statement_id;
            // a genesis bundle is no row, and goes another way
            let Some(row) = RowId::of_statement(&s.bytes) else {
                continue;
            };
            if crossed.contains(&id) || served(from.store, &row, to.node).await != MayReceive::Yes {
                continue;
            }
            let put = to
                .store
                .apply_replicated_statement_from(&s.bytes, &row.0, &from.node.pen.iss)
                .await;
            // what is dated after the scene's day stays where it is (`agent_forgetting_purged.rs`)
            if let Err(ciris_persist::federation::Error::ClockSkewViolation { .. }) = put {
                continue;
            }
            let put = put.expect("the peer's door");
            if let ReplicatedStatementOutcome::Refused { .. } = put {
                panic!("the peer's door refused a row: {put:?}");
            }
            crossed.insert(id);
            any = true;
        }
    }
}
