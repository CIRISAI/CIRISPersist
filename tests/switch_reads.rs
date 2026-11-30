//! STEP 0 of the v62 switch plan (`FSD/v62_release/SWITCH_PLAN.md`, section 4):
//! the ACCEPTANCE TEST of every later step. It runs on today's (old) path and
//! records what the PUBLIC host calls answer; later steps must keep the
//! positive answers and the negative ones.
//!
//! Two engines. The scene PRODUCES with the real producers, one engine per
//! actor (each rooted: `Engine::with_signer` imports the baked genesis); every
//! statement an actor makes is offered to a collector engine A through the
//! public door `Engine::put_edition2_statement`, and A's admission order is
//! the order everything is carried in. Each statement A holds is then carried
//! to a fresh engine B through the same public door: once in A's order and once
//! REVERSED (two separate engines); after the reversed carry every statement is
//! offered a second time in order (the old door does not keep a statement that
//! waits on an unknown key: a real replicator re-offers), and the statements
//! that needed the second offer are printed.
//!
//! B is then asked through PUBLIC `Engine` / `FederationDirectory` /
//! `ask::route_read` calls only, and each answer is compared with the
//! expectation written here. A line `RESULT <scenario> <read> <method>
//! expected=.. got=..` is printed for every read. Where the OLD path answers
//! something this test believes wrong, the single assertion carries a
//! `KNOWN_OLD_PATH` marker: the test pins the old answer through it, so each
//! marker is a line item to flip when the new door lands. A scenario that
//! cannot be produced is printed as `NOT_PRODUCIBLE: <call and error>`.

#![cfg(feature = "sqlite")]

use ciris_keyring::{MlDsa65SoftwareSigner, PqcSigner};
use ciris_persist::ask::produce::{
    accept_invitation, content_row, content_withdraw, counted_removal, counted_widening,
    found_room, further_voice, resign, Change, ContentFacts, Founder, Founding, GroupKind, Pen,
    ResignRefs, Retraction, RoomVoice,
};
use ciris_persist::ask::reads::RouteAnswer;
use ciris_persist::ask::route_read::route_of_node;
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::emit::{draft_row, key_record_payload, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::occurrence::{
    current_roster_heads, publish_bind, BindTerms, BindTransport,
};
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::federation::edition2::store::StatementCursor;
use ciris_persist::federation::withdrawn_content::{held_row_state, HeldRowState};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY;
use ciris_verify_core::edition2::{identity_ref, identity_ref_thumbprint, thumbprint};
use ed25519_dalek::SigningKey;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::future::Future;
use std::sync::Arc;

type Bytes = Vec<u8>;
type Digest = [u8; 32];

// ------------------------------------------------------------------ plumbing

/// ML-DSA-65 signing overflows a 2 MB test-thread stack: the body runs on a
/// thread with a large stack, on a runtime whose workers have one.
fn big<Fut, F>(f: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = ()>,
{
    std::thread::Builder::new()
        .name("switch-reads".into())
        .stack_size(256 << 20)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_stack_size(256 << 20)
                .enable_all()
                .build()
                .expect("runtime")
                .block_on(f());
        })
        .expect("spawn")
        .join()
        .expect("the scenario body ran");
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).expect("clock")
}

/// A strictly later instant each call.
async fn tick() -> u64 {
    tokio::time::sleep(std::time::Duration::from_millis(4)).await;
    now_ms()
}

fn clip(s: String) -> String {
    const MAX: usize = 150;
    if s.chars().count() > MAX {
        let head: String = s.chars().take(MAX).collect();
        format!("{head}...")
    } else {
        s
    }
}

fn show<T: Debug, E: Debug>(r: &Result<T, E>) -> String {
    match r {
        Ok(v) => clip(format!("Ok({v:?})")),
        Err(e) => clip(format!("Err({e:?})")),
    }
}

fn show_long<T: Debug, E: Debug>(r: &Result<T, E>) -> String {
    match r {
        Ok(v) => clip(format!("Ok({v:?})")),
        Err(e) => format!("Err({e:?})"),
    }
}

/// A rooted engine that signs nothing of its own (collector A, carrier B).
async fn fresh() -> Engine {
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x62; 32]),
        "switch-reads-b".into(),
        None,
        None,
    ));
    Engine::with_signer(signer, "sqlite::memory:")
        .await
        .expect("engine")
}

struct W {
    name: &'static str,
    eng: Engine,
    signer: Arc<LocalSigner>,
    iref: String,
    pen: Pen,
}

async fn actor(name: &'static str, seed: u8) -> W {
    let pq_id = format!("sw-mldsa-{name}");
    let pq = MlDsa65SoftwareSigner::from_seed_bytes(&[seed.wrapping_add(100); 32], &pq_id)
        .expect("ml-dsa seed");
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("sw-{name}"),
        Some(Arc::new(pq) as Arc<dyn PqcSigner>),
        Some(pq_id),
    ));
    let eng = Engine::with_signer(signer.clone(), "sqlite::memory:")
        .await
        .expect("engine");
    let iref = signer.federation_id().await;
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    if iss != iref {
        println!("NOTE {name}: pen.iss {iss} differs from federation_id {iref}");
    }
    W {
        name,
        eng,
        signer,
        iref,
        pen: Pen { kid, iss },
    }
}

/// Every statement `e` holds, in its admission order.
async fn held(e: &Engine) -> Vec<Bytes> {
    let d = e.federation_directory();
    let mut cursor: Option<StatementCursor> = None;
    let mut out = Vec::new();
    loop {
        let page = d
            .edition2_statements_since(cursor.as_ref(), 1000)
            .await
            .expect("statements since");
        let Some(last) = page.last() else { break };
        cursor = Some(last.cursor);
        out.extend(page.into_iter().map(|s| s.bytes));
    }
    out
}

/// Does `e` hold this exact statement (as a voice of its row)?
async fn is_held(e: &Engine, bytes: &[u8]) -> bool {
    let Some(id) = RowId::of_statement(bytes) else {
        return false;
    };
    e.federation_directory()
        .edition2_voices(&id)
        .await
        .map(|v| v.iter().any(|s| s == bytes))
        .unwrap_or(false)
}

fn row_of(bytes: &[u8]) -> RowId {
    RowId::of_statement(bytes).expect("a row statement")
}

fn family_of(bytes: &[u8]) -> String {
    decode_statement(bytes).map_or_else(|e| format!("undecodable({e})"), |a| a.family)
}

// ------------------------------------------------------------ the result table

#[derive(Default)]
struct Table {
    scen: &'static str,
    lines: Vec<String>,
    bad: Vec<String>,
}

impl Table {
    fn note(&mut self, s: impl Into<String>) {
        let s = s.into();
        println!("{s}");
        self.lines.push(s);
    }

    /// One read: the method called, what B answered, whether that equals the
    /// expectation. `known` = (why the old answer is wrong, the old answer):
    /// the test then pins the old answer instead of the expectation.
    fn row(
        &mut self,
        read: &str,
        method: &str,
        expected: &str,
        got: &str,
        known: Option<(&str, &str)>,
    ) {
        let mut line = format!(
            "RESULT {} {read} {method} expected={expected} got={got}",
            self.scen
        );
        if let Some((why, old)) = known {
            line.push_str(&format!(" KNOWN_OLD_PATH: {why}"));
            if got != old {
                self.bad.push(format!(
                    "{read}: KNOWN_OLD_PATH pins {old:?} but the old path answered {got:?}"
                ));
            }
            if expected.split('|').any(|e| e == got) {
                self.bad.push(format!(
                    "{read}: marked KNOWN_OLD_PATH but the answer now equals the expectation"
                ));
            }
        } else if !expected.split('|').any(|e| e == got) {
            self.bad
                .push(format!("{read}: expected {expected:?} got {got:?}"));
        }
        self.note(line);
    }

    fn finish(self) {
        println!(
            "\n==================== TABLE {} ====================",
            self.scen
        );
        for l in &self.lines {
            println!("{l}");
        }
        println!(
            "==================== END {} ====================",
            self.scen
        );
        assert!(
            self.bad.is_empty(),
            "{}: unexpected answers:\n{}",
            self.scen,
            self.bad.join("\n")
        );
    }
}

// ------------------------------------------------------------------- the scene

struct Scene {
    a: Engine,
    actors: Vec<W>,
    genesis: BTreeSet<Bytes>,
    seen: BTreeSet<Bytes>,
    /// What A holds beyond the genesis, in A's admission order.
    order: Vec<Bytes>,
    marks: Vec<(String, Vec<Bytes>)>,
    /// Every statement A held at any stage, in the order first held (A
    /// drops a withdrawn row's bytes at its descent).
    ever: Vec<Bytes>,
    /// The last producer outcome `submit` printed.
    last: String,
    labels: BTreeMap<String, String>,
    t: Table,
}

struct Carried {
    eng: Engine,
}

impl Scene {
    async fn new(scen: &'static str, who: &[(&'static str, u8)]) -> Scene {
        let a = fresh().await;
        let mut actors = Vec::new();
        for (n, s) in who {
            actors.push(actor(n, *s).await);
        }
        let mut genesis: BTreeSet<Bytes> = held(&a).await.into_iter().collect();
        for w in &actors {
            genesis.extend(held(&w.eng).await);
        }
        let mut labels = BTreeMap::new();
        for w in &actors {
            labels.insert(w.iref.clone(), w.name.to_owned());
            labels.insert(w.pen.iss.clone(), w.name.to_owned());
            labels.insert(identity_ref(&w.pen.kid), w.name.to_owned());
        }
        Scene {
            a,
            actors,
            seen: genesis.clone(),
            genesis,
            order: Vec::new(),
            marks: Vec::new(),
            ever: Vec::new(),
            last: String::new(),
            labels,
            t: Table {
                scen,
                ..Table::default()
            },
        }
    }

    fn ix(&self, who: &str) -> usize {
        self.actors
            .iter()
            .position(|w| w.name == who)
            .unwrap_or_else(|| panic!("no actor {who}"))
    }

    fn w(&self, who: &str) -> &W {
        &self.actors[self.ix(who)]
    }

    fn lab(&self, s: &str) -> String {
        self.labels
            .get(s)
            .cloned()
            .unwrap_or_else(|| format!("?{}", s.chars().take(14).collect::<String>()))
    }

    fn set<I: IntoIterator<Item = String>>(&self, items: I) -> String {
        let mut v: Vec<String> = items.into_iter().map(|s| self.lab(&s)).collect();
        v.sort();
        v.dedup();
        format!("[{}]", v.join(","))
    }

    fn describe(&self, b: &[u8]) -> String {
        match decode_statement(b) {
            Ok(a) => format!(
                "{} {} sub={} signer={}",
                a.family,
                a.row_type,
                self.lab(&a.sub),
                self.lab(&identity_ref(&a.kid))
            ),
            Err(e) => format!("undecodable({e})"),
        }
    }

    /// Spread every statement any actor holds to A and to the other actors, in
    /// the order found; then recompute A's admission order.
    async fn sync(&mut self, stage: &str) {
        for i in 0..self.actors.len() {
            for b in held(&self.actors[i].eng).await {
                if !self.seen.insert(b.clone()) {
                    continue;
                }
                let r = self.a.put_edition2_statement(&b, None).await;
                let line = format!("A <- {} : {}", self.describe(&b), show(&r));
                self.t.note(line);
                for j in 0..self.actors.len() {
                    if j != i {
                        let _ = self.actors[j].eng.put_edition2_statement(&b, None).await;
                    }
                }
            }
        }
        self.order = held(&self.a)
            .await
            .into_iter()
            .filter(|b| !self.genesis.contains(b))
            .collect();
        for b in &self.order {
            if !self.ever.contains(b) {
                self.ever.push(b.clone());
            }
        }
        self.marks.push((stage.to_owned(), self.order.clone()));
    }

    /// What A held right after the sync named `stage`.
    fn snapshot(&self, stage: &str) -> Vec<Bytes> {
        self.marks
            .iter()
            .rev()
            .find(|(s, _)| s == stage)
            .unwrap_or_else(|| panic!("no mark {stage}"))
            .1
            .clone()
    }

    /// Offer to `b` what A held at `stage` and `b` has not been offered yet.
    async fn offer_stage(&mut self, b: &Engine, stage: &str, done: &mut BTreeSet<Bytes>) {
        for s in self.snapshot(stage) {
            if done.insert(s.clone()) {
                let r = b.put_edition2_statement(&s, None).await;
                if r.is_err() {
                    let line = format!(
                        "STAGE {stage}: B refused {} : {}",
                        self.describe(&s),
                        show(&r)
                    );
                    self.t.note(line);
                }
            }
        }
    }

    /// Sign `d` with `who`'s own key and offer it to `who`'s own door.
    async fn submit(&mut self, who: &str, d: &Draft, what: &str) -> (Bytes, bool) {
        let i = self.ix(who);
        let st = self.actors[i].eng.sign_draft(d).await.expect("sign draft");
        let r = self.actors[i].eng.put_edition2_statement(&st, None).await;
        self.last = show_long(&r);
        self.t
            .note(format!("PRODUCE {what} by {who}: {}", self.last));
        (st, r.is_ok())
    }

    async fn register(&mut self, who: &str, identity_type: &str) {
        let i = self.ix(who);
        let r = self.actors[i]
            .eng
            .register_self_federation_key(identity_type, None, None)
            .await;
        self.t.note(format!(
            "PRODUCE register_self_federation_key({identity_type}) by {who}: {}",
            show(&r)
        ));
        r.unwrap_or_else(|e| panic!("register_self_federation_key({who}): {e}"));
    }

    /// Carry `order` to a fresh engine B (forward or reversed), then offer all
    /// of it again in order; print the statements that needed the second offer.
    async fn carry(&mut self, order: &[Bytes], reversed: bool, tag: &str) -> Carried {
        let b = fresh().await;
        let n = order.len();
        let idx: Vec<usize> = if reversed {
            (0..n).rev().collect()
        } else {
            (0..n).collect()
        };
        for &i in &idx {
            let r = b.put_edition2_statement(&order[i], None).await;
            if r.is_err() {
                let line = format!(
                    "CARRY {tag}: B refused {} : {}",
                    self.describe(&order[i]),
                    show(&r)
                );
                self.t.note(line);
            }
        }
        let mut miss1 = Vec::new();
        for (i, s) in order.iter().enumerate() {
            if !is_held(&b, s).await {
                miss1.push(i);
            }
        }
        for s in order {
            let _ = b.put_edition2_statement(s, None).await;
        }
        let mut miss2 = Vec::new();
        for (i, s) in order.iter().enumerate() {
            if !is_held(&b, s).await {
                miss2.push(i);
            }
        }
        let second: Vec<String> = miss1
            .iter()
            .filter(|i| !miss2.contains(i))
            .map(|i| format!("#{i} {}", self.describe(&order[*i])))
            .collect();
        let never: Vec<String> = miss2
            .iter()
            .map(|i| format!("#{i} {}", self.describe(&order[*i])))
            .collect();
        self.t.note(format!(
            "CARRY {tag}: {n} statements, reversed={reversed}; needed a SECOND offer: {second:?}; not kept after two offers: {never:?}"
        ));
        Carried { eng: b }
    }

    // ------------------------------------------------------------------ reads

    async fn r_key(&self, e: &Engine, key: &str) -> String {
        match e.federation_directory().lookup_public_key(key).await {
            Ok(Some(_)) => "Some".into(),
            Ok(None) => "None".into(),
            Err(x) => clip(format!("ERR({x})")),
        }
    }

    async fn r_route(&self, e: &Engine, node: &str, route: &RowId) -> String {
        let at = i64::try_from(now_ms()).expect("clock") + 1_000;
        match route_of_node(e.federation_directory().as_ref(), node, at, None).await {
            Ok(RouteAnswer::InForce(r, _)) => {
                if r == *route {
                    "InForce(route)".into()
                } else {
                    "InForce(other)".into()
                }
            }
            Ok(RouteAnswer::None) => "None".into(),
            Ok(o) => clip(format!("{o:?}")),
            Err(x) => clip(format!("ERR({x:?})")),
        }
    }

    async fn r_destinations(&self, e: &Engine, node: &str) -> String {
        match e
            .federation_directory()
            .list_transport_destinations_for(node)
            .await
        {
            Ok(v) => v.len().to_string(),
            Err(x) => clip(format!("ERR({x})")),
        }
    }

    async fn r_devices(&self, e: &Engine, person: &str) -> String {
        match e
            .federation_directory()
            .list_identity_occurrences_active(person)
            .await
        {
            Ok(v) => self.set(v.into_iter().map(|o| o.occurrence_key_id)),
            Err(x) => clip(format!("ERR({x})")),
        }
    }

    async fn r_keys_of(&self, e: &Engine, person: &str) -> String {
        match e
            .federation_directory()
            .lookup_keys_for_identity(person)
            .await
        {
            Ok(v) => self.set(v.into_iter().map(|k| k.key_id)),
            Err(x) => clip(format!("ERR({x})")),
        }
    }

    async fn r_owner(&self, e: &Engine, node: &str) -> String {
        match e.owner_of(node).await {
            Ok(Some(o)) => self.lab(&o),
            Ok(None) => "None".into(),
            Err(x) => clip(format!("ERR({x})")),
        }
    }

    async fn r_binding(&self, e: &Engine, node: &str) -> String {
        match e.node_owner_binding(node).await {
            Ok(Some(b)) => self.lab(&b.owner),
            Ok(None) => "None".into(),
            Err(x) => clip(format!("ERR({x})")),
        }
    }

    async fn r_stewarded(&self, e: &Engine, person: &str, node: &str) -> String {
        match e.nodes_stewarded_by(person).await {
            Ok(v) => {
                if v.iter().any(|n| n == node) {
                    "N listed".into()
                } else {
                    "N not listed".into()
                }
            }
            Err(x) => clip(format!("ERR({x})")),
        }
    }

    async fn r_community(&self, e: &Engine, gid: &str) -> String {
        match e.federation_directory().lookup_community(gid).await {
            Ok(Some(_)) => "Some".into(),
            Ok(None) => "None".into(),
            Err(x) => clip(format!("ERR({x})")),
        }
    }

    async fn r_members(&self, e: &Engine, gid: &str) -> String {
        match e.active_community_members(gid).await {
            Ok(v) => self.set(v.into_iter().map(|m| m.key_id)),
            Err(x) if x.to_string().contains("names unknown community_key_id") => {
                "[](unknown community)".into()
            }
            Err(x) => clip(format!("ERR({x})")),
        }
    }

    async fn r_rooms_of(&self, e: &Engine, member: &str, gid: &str) -> String {
        match e
            .federation_directory()
            .list_communities_for_member_active(member)
            .await
        {
            Ok(v) => {
                if v.iter().any(|c| c.community_key_id == gid) {
                    "in".into()
                } else {
                    "out".into()
                }
            }
            Err(x) => clip(format!("ERR({x})")),
        }
    }

    async fn r_content_state(&self, e: &Engine, row: &RowId) -> String {
        match held_row_state(e.federation_directory().as_ref(), &row.hex()).await {
            Ok(HeldRowState::Held(_)) => "Held".into(),
            Ok(HeldRowState::Withdrawn { .. }) => "Withdrawn".into(),
            Ok(HeldRowState::Purged { .. }) => "Purged".into(),
            Ok(HeldRowState::NotHeld) => "NotHeld".into(),
            Err(x) => clip(format!("ERR({x})")),
        }
    }

    async fn r_content_voices(&self, e: &Engine, row: &RowId) -> String {
        match e.federation_directory().edition2_voices(row).await {
            Ok(v) => format!("{} voice(s)", v.len()),
            Err(x) => clip(format!("ERR({x})")),
        }
    }
}

// --------------------------------------------------------------- producers

/// The route row of `node` through `publish_bind` (the self pair: the node's
/// own voice), its `refs.head` the identity's current roster head.
async fn bind(sc: &mut Scene, node: &str) -> RowId {
    let n = sc.w(node);
    let d = n.eng.federation_directory();
    let head = current_roster_heads(d.as_ref(), &n.iref)
        .await
        .expect("heads")
        .expect("a roster head")
        .0;
    let xw = |m: u32, a: u32| -> Vec<u8> { (0..1216u32).map(|i| (i * m + a) as u8).collect() };
    let terms = BindTerms {
        author: n.iref.clone(),
        identity_key_id: n.iref.clone(),
        occurrence_key_id: n.iref.clone(),
        device_class: "server".into(),
        asserted_at_ms: now_ms(),
        transport: Some(BindTransport {
            reticulum_x25519_pubkey: vec![0x31; 32],
            reticulum_ed25519_pubkey: vec![0x32; 32],
            app_name: "ciris.federation".into(),
            aspects: vec!["serve".into()],
            transit_xwing_pubkey: Some(xw(7, 1)),
            onion_hop_xwing_pubkey: Some(xw(11, 3)),
        }),
        head: Some(head),
        ..Default::default()
    };
    let out = publish_bind(d.as_ref(), Some(&n.signer), None, &terms).await;
    let line = format!("PRODUCE publish_bind (route row) by {node}: {}", show(&out));
    let out = out.unwrap_or_else(|e| panic!("publish_bind: {e}"));
    assert!(out.landed, "the bind landed: {out:?}");
    sc.t.note(line);
    RowId(
        hex::decode(&out.row_id)
            .expect("hex")
            .try_into()
            .expect("32 bytes"),
    )
}

struct Room {
    gid: String,
    founding_row: Digest,
    f1_voice: Bytes,
    f2_voice: Bytes,
    founded_at: u64,
}

fn founder(w: &W) -> Founder {
    Founder {
        key: w.pen.iss.clone(),
        role: None,
    }
}

/// A public room founded by F1 and F2 (two voices of one row).
async fn found(sc: &mut Scene) -> Room {
    for who in ["F1", "F2", "M", "M2"] {
        if sc.actors.iter().any(|w| w.name == who) {
            sc.register(who, "user").await;
        }
    }
    sc.sync("keys").await;
    let founders = [founder(sc.w("F1")), founder(sc.w("F2"))];
    let founded_at = tick().await;
    let nonce = [7u8; 32];
    let f = found_room(
        &sc.w("F1").pen,
        &Founding {
            kind: GroupKind::Community,
            name: "room",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: founded_at,
            nonce: &nonce,
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let (f1, _) = sc.submit("F1", &f.draft, "found_room voice F1").await;
    sc.sync("founding voice F1").await;
    let v2 = further_voice(&f1, &sc.w("F2").pen).expect("further voice");
    let (f2, _) = sc.submit("F2", &v2, "found_room voice F2").await;
    sc.sync("founded").await;
    Room {
        gid: f.group,
        founding_row: row_of(&f1).0,
        f1_voice: f1,
        f2_voice: f2,
        founded_at,
    }
}

/// invite + accept + counted widening (two voices): the member is admitted over
/// `head`. Returns the widening's row id, or the error that stopped it.
async fn admit(
    sc: &mut Scene,
    gid: &str,
    head: Digest,
    member: &'static str,
) -> Result<Digest, String> {
    let m_iss = sc.w(member).pen.iss.clone();
    let expires = chrono::Utc::now() + chrono::Duration::days(7);
    let prop = sc
        .w("F1")
        .eng
        .propose_membership("community", gid, &m_iss, Some("member"), expires)
        .await;
    sc.t.note(format!(
        "PRODUCE propose_membership({member}) by F1: {}",
        show(&prop)
    ));
    let prop = prop.map_err(|e| format!("Engine::propose_membership: {e}"))?;
    let proposal: Digest = hex::decode(prop.row_id())
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| format!("proposal row id {:?} is not 32 hex bytes", prop.row_id()))?;
    sc.sync(&format!("{member} proposal")).await;
    let at = tick().await;
    let acc = accept_invitation(
        &sc.w(member).pen,
        GroupKind::Community,
        gid,
        &proposal,
        Some("member"),
        &RoomVoice::Public,
        at,
    )
    .map_err(|e| format!("accept_invitation: {e}"))?;
    let (acc_st, ok) = sc
        .submit(member, &acc, &format!("accept_invitation({member})"))
        .await;
    if !ok {
        return Err(format!(
            "accept_invitation({member}) refused by its own door"
        ));
    }
    sc.sync(&format!("{member} acceptance")).await;
    let acc_row = row_of(&acc_st).0;
    let at = tick().await;
    let change = Change {
        kind: GroupKind::Community,
        group: gid,
        member: &m_iss,
        head: &head,
        effective_at_ms: at,
        asserted_at_ms: at,
        voice: RoomVoice::Public,
    };
    let wd = counted_widening(&sc.w("F1").pen, &change, &acc_row, Some("member"), at)
        .map_err(|e| format!("counted_widening: {e}"))?;
    let (w1, ok1) = sc
        .submit("F1", &wd, &format!("counted_widening({member}) voice F1"))
        .await;
    sc.sync(&format!("{member} widening voice F1")).await;
    let v2 = further_voice(&w1, &sc.w("F2").pen).map_err(|e| format!("further_voice: {e}"))?;
    let (_, ok2) = sc
        .submit("F2", &v2, &format!("counted_widening({member}) voice F2"))
        .await;
    if !(ok1 && ok2) {
        return Err(format!(
            "counted_widening({member}) over head {}: voice F1 accepted={ok1}, voice F2 accepted={ok2}",
            hex::encode(head)
        ));
    }
    Ok(row_of(&w1).0)
}

// ------------------------------------------------------------------ S1 node

async fn node_reads(
    sc: &mut Scene,
    tag: &str,
    e: &Engine,
    n_iref: &str,
    route: &RowId,
    expect: (&str, &str, &str),
) {
    let got = sc.r_key(e, n_iref).await;
    sc.t.row(
        &format!("{tag}:node_key_found"),
        "federation_directory().lookup_public_key",
        expect.0,
        &got,
        None,
    );
    let got = sc.r_route(e, n_iref, route).await;
    sc.t.row(
        &format!("{tag}:route_in_force"),
        "ask::route_read::route_of_node",
        expect.1,
        &got,
        None,
    );
    let got = sc.r_destinations(e, n_iref).await;
    sc.t.row(
        &format!("{tag}:route_destinations"),
        "federation_directory().list_transport_destinations_for",
        expect.2,
        &got,
        None,
    );
}

#[test]
fn s1_a_node_its_key_record_and_its_route_row() {
    big(s1);
}

async fn s1() {
    let mut sc = Scene::new("S1", &[("N", 0x61)]).await;
    sc.register("N", "node").await;
    sc.sync("record").await;
    let route = bind(&mut sc, "N").await;
    sc.sync("route").await;
    let n = sc.w("N").iref.clone();
    let order = sc.order.clone();
    let fwd = sc.carry(&order, false, "S1 forward").await;
    node_reads(
        &mut sc,
        "fwd",
        &fwd.eng,
        &n,
        &route,
        ("Some", "InForce(route)", "1"),
    )
    .await;
    let rev = sc.carry(&order, true, "S1 reversed").await;
    node_reads(
        &mut sc,
        "rev",
        &rev.eng,
        &n,
        &route,
        ("Some", "InForce(route)", "1"),
    )
    .await;
    // NEGATIVE: the key record without the route row.
    let no_route: Vec<Bytes> = order
        .iter()
        .filter(|b| row_of(b) != route)
        .cloned()
        .collect();
    let neg = sc.carry(&no_route, false, "S1 record only").await;
    node_reads(
        &mut sc,
        "neg_no_route",
        &neg.eng,
        &n,
        &route,
        ("Some", "None", "0"),
    )
    .await;
    sc.t.finish();
}

// ------------------------------------------------- S2 a person and a device

const KNOWN_DEVICE_ADD: &str = "the old door refuses the device add at these pins (publish_self_occurrence: GovernancePolicyRefused self_roster_add policy_row_unreadable on the person's voice; the device's key record under the person: kid_not_of_iss), so the person has no device; a person with a second device is unanswerable today";

#[test]
fn s2_a_person_and_a_second_device() {
    big(s2);
}

async fn s2() {
    let mut sc = Scene::new("S2", &[("P", 0x71), ("D", 0x72)]).await;
    sc.register("P", "user").await;
    sc.register("D", "user").await;
    sc.sync("records").await;
    let p_iref = sc.w("P").iref.clone();
    let d_iref = sc.w("D").iref.clone();
    // The add: the device's occurrence under the person, both voices (the
    // person's pen is in hand).
    let p_signer = sc.w("P").signer.clone();
    let r = sc
        .w("D")
        .eng
        .publish_self_occurrence(&p_iref, "phone", None, Some(&p_signer))
        .await;
    sc.t.note(format!(
        "PRODUCE publish_self_occurrence(person, phone) by D (author signer P): {}",
        show(&r)
    ));
    sc.sync("add").await;
    // The device's key record under the person (iss person, kid device): no
    // one-call producer; the public building blocks.
    let dkey = composite_public_key(&sc.w("D").signer).await.expect("key");
    let kid = thumbprint(&dkey);
    let at = tick().await;
    let payload = key_record_payload(&dkey, &["user"], &p_iref, at, None, None).expect("payload");
    let draft = draft_row(
        &kid,
        &p_iref,
        &d_iref,
        "scores",
        KEY_RECORD_FAMILY,
        &payload,
    )
    .expect("draft");
    let (dev_rec, dev_rec_ok) = sc
        .submit(
            "D",
            &draft,
            "device key record under the person (draft_row)",
        )
        .await;
    sc.sync("device record").await;

    let order = sc.order.clone();
    let fwd = sc.carry(&order, false, "S2 forward").await;
    let rev = sc.carry(&order, true, "S2 reversed").await;
    for (tag, e) in [("fwd", &fwd.eng), ("rev", &rev.eng)] {
        let got = sc.r_devices(e, &p_iref).await;
        sc.t.row(
            &format!("{tag}:person_devices"),
            "federation_directory().list_identity_occurrences_active",
            "[D]",
            &got,
            Some((KNOWN_DEVICE_ADD, "[]")),
        );
        let got = sc.r_keys_of(e, &p_iref).await;
        sc.t.row(
            &format!("{tag}:person_keys"),
            "federation_directory().lookup_keys_for_identity",
            "[D,P]",
            &got,
            Some((KNOWN_DEVICE_ADD, "[P]")),
        );
    }
    // NEGATIVE: the device's key record carried without its add (the
    // occurrence statements left out).
    let mut no_add: Vec<Bytes> = order
        .iter()
        .filter(|b| !family_of(b).starts_with("identity:occurrence"))
        .cloned()
        .collect();
    if !dev_rec_ok && !no_add.contains(&dev_rec) {
        // The old door refused the device's record under the person: offer
        // the signed statement to B all the same (the case asked for).
        no_add.push(dev_rec);
    }
    sc.t.note(format!(
        "NEG device record without its add: {} of {} statements carried",
        no_add.len(),
        order.len()
    ));
    let neg = sc.carry(&no_add, false, "S2 no add").await;
    let got = sc.r_devices(&neg.eng, &p_iref).await;
    sc.t.row(
        "neg_no_add:person_devices",
        "federation_directory().list_identity_occurrences_active",
        "[]",
        &got,
        None,
    );
    let got = sc.r_keys_of(&neg.eng, &p_iref).await;
    sc.t.row(
        "neg_no_add:person_keys",
        "federation_directory().lookup_keys_for_identity",
        "[P]",
        &got,
        None,
    );
    sc.t.finish();
}

// ------------------------------------------------------- S3 an owner binding

#[test]
fn s3_an_owner_binding_of_the_node_by_the_person() {
    big(s3);
}

async fn s3() {
    let mut sc = Scene::new("S3", &[("N", 0x61), ("P", 0x71)]).await;
    sc.register("N", "node").await;
    sc.register("P", "user").await;
    sc.sync("records").await;
    let route = bind(&mut sc, "N").await;
    sc.sync("route").await;
    let n_iref = sc.w("N").iref.clone();
    let p_iref = sc.w("P").iref.clone();
    let draft = sc
        .w("N")
        .eng
        .owner_binding_draft(
            &n_iref,
            &["infra:serve".to_owned()],
            &p_iref,
            &hex::encode(identity_ref_thumbprint(&p_iref).expect("an identity-ref")),
            now_ms(),
        )
        .await
        .unwrap_or_else(|e| panic!("owner_binding_draft: {e}"));
    let owner_st = sc.w("P").eng.sign_draft(&draft).await.expect("owner signs");
    let out = sc.w("N").eng.submit_owner_binding(&owner_st).await;
    sc.t.note(format!(
        "PRODUCE owner_binding_draft + sign_draft(P) + submit_owner_binding(N): {}",
        show(&out)
    ));
    sc.sync("binding").await;
    let binding_row = row_of(&owner_st);
    let order = sc.order.clone();
    let voices: Vec<&Bytes> = order.iter().filter(|b| row_of(b) == binding_row).collect();
    sc.t.note(format!(
        "binding row {} has {} statement(s) held by A",
        binding_row.hex(),
        voices.len()
    ));

    let fwd = sc.carry(&order, false, "S3 forward").await;
    let rev = sc.carry(&order, true, "S3 reversed").await;
    for (tag, e) in [("fwd", &fwd.eng), ("rev", &rev.eng)] {
        let got = sc.r_owner(e, &n_iref).await;
        sc.t.row(
            &format!("{tag}:owner_of_node"),
            "Engine::owner_of",
            "P",
            &got,
            None,
        );
        let got = sc.r_binding(e, &n_iref).await;
        sc.t.row(
            &format!("{tag}:node_owner_binding"),
            "Engine::node_owner_binding",
            "P",
            &got,
            None,
        );
        let got = sc.r_stewarded(e, &p_iref, &n_iref).await;
        sc.t.row(
            &format!("{tag}:nodes_of_owner"),
            "Engine::nodes_stewarded_by",
            "N listed",
            &got,
            None,
        );
        let got = sc.r_route(e, &n_iref, &route).await;
        sc.t.row(
            &format!("{tag}:route_in_force"),
            "ask::route_read::route_of_node",
            "InForce(route)",
            &got,
            None,
        );
    }
    // NEGATIVES: only ONE of the binding's two statements; then neither.
    let cases: [(&str, Vec<Bytes>); 3] = [
        (
            "neg_owner_voice_only",
            order
                .iter()
                .filter(|b| row_of(b) != binding_row || **b == owner_st)
                .cloned()
                .collect(),
        ),
        (
            "neg_node_voice_only",
            order
                .iter()
                .filter(|b| row_of(b) != binding_row || **b != owner_st)
                .cloned()
                .collect(),
        ),
        (
            "neg_no_binding",
            order
                .iter()
                .filter(|b| row_of(b) != binding_row)
                .cloned()
                .collect(),
        ),
    ];
    for (tag, set) in cases {
        let neg = sc.carry(&set, false, &format!("S3 {tag}")).await;
        let got = sc.r_owner(&neg.eng, &n_iref).await;
        sc.t.row(
            &format!("{tag}:owner_of_node"),
            "Engine::owner_of",
            "None",
            &got,
            None,
        );
        let got = sc.r_binding(&neg.eng, &n_iref).await;
        sc.t.row(
            &format!("{tag}:node_owner_binding"),
            "Engine::node_owner_binding",
            "None",
            &got,
            None,
        );
        let got = sc.r_stewarded(&neg.eng, &p_iref, &n_iref).await;
        sc.t.row(
            &format!("{tag}:nodes_of_owner"),
            "Engine::nodes_stewarded_by",
            "N not listed",
            &got,
            None,
        );
    }
    sc.t.finish();
}

// ------------------------------------------------------------------- S4 room

const KNOWN_RIVAL: &str = "two founding rows (two row ids, one room id, both fully voiced) are rivals and the room has no answer, but the old door keeps the first and answers as if the rival never came";

#[test]
fn s4_a_public_room_two_founders_members_admitted_removed_and_resigned() {
    big(s4);
}

async fn s4() {
    let mut sc = Scene::new(
        "S4",
        &[("F1", 0x81), ("F2", 0x82), ("M", 0x83), ("M2", 0x84)],
    )
    .await;
    let room = found(&mut sc).await;
    let gid = room.gid.clone();
    let m = sc.w("M").pen.iss.clone();
    let m2 = sc.w("M2").pen.iss.clone();
    // Every counted change is over the room's founding roster version (the
    // head of `membership:*` rows the old door refuses: "refs.head names a row
    // of membership:.stage, not a group roster").
    let head = room.founding_row;
    sc.t.note(format!("ROOM gid={gid} founding_row={}", hex::encode(head)));
    let mut stages: Vec<(String, String, &str, &str)> =
        vec![("founded".into(), "[F1,F2]".into(), "", "")];
    let mut members: Vec<&str> = vec!["F1", "F2"];

    // admit M, admit M2 (invite, accept, counted widening)
    let mut m_in = false;
    for who in ["M", "M2"] {
        match admit(&mut sc, &gid, head, who).await {
            Ok(_) => {
                let stage = format!("admit {who}");
                sc.sync(&stage).await;
                members.push(who);
                let mut v = members.clone();
                v.sort_unstable();
                stages.push((stage, format!("[{}]", v.join(",")), who, "in"));
                if who == "M" {
                    m_in = true;
                }
            }
            Err(e) => sc.t.note(format!("NOT_PRODUCIBLE: admit {who}: {e}")),
        }
    }
    if m_in {
        // remove M (counted, two voices)
        let at = tick().await;
        let change = Change {
            kind: GroupKind::Community,
            group: &gid,
            member: &m,
            head: &head,
            effective_at_ms: at,
            asserted_at_ms: at,
            voice: RoomVoice::Public,
        };
        let rm = counted_removal(&sc.w("F1").pen, &change, at, &[], None).expect("removal draft");
        let (r1, ok1) = sc.submit("F1", &rm, "counted_removal(M) voice F1").await;
        sc.sync("removal voice F1").await;
        let v2 = further_voice(&r1, &sc.w("F2").pen).expect("voice");
        let (_, ok2) = sc.submit("F2", &v2, "counted_removal(M) voice F2").await;
        sc.sync("removal voice F2").await;
        // four members: a majority is three voices; M2 is the third.
        let v3 = further_voice(&r1, &sc.w("M2").pen).expect("voice");
        let (_, ok3) = sc.submit("M2", &v3, "counted_removal(M) voice M2").await;
        sc.sync("remove M").await;
        let ok2 = ok2 && ok3;
        if ok1 && ok2 {
            members.retain(|x| *x != "M");
            let mut v = members.clone();
            v.sort_unstable();
            stages.push(("remove M".into(), format!("[{}]", v.join(",")), "M", "out"));
        } else {
            sc.t.note(format!(
                "NOT_PRODUCIBLE: counted_removal(M): voice F1 accepted={ok1}, voice F2 accepted={ok2}"
            ));
        }
    }
    if members.contains(&"M2") {
        // M2 resigns
        let at = tick().await;
        let rs = resign(
            &sc.w("M2").pen,
            GroupKind::Community,
            &gid,
            &ResignRefs::PublicRoom { head: &head },
            at,
        )
        .expect("resign draft");
        let (_, ok) = sc.submit("M2", &rs, "resign(M2)").await;
        sc.sync("M2 resigns").await;
        if ok {
            members.retain(|x| *x != "M2");
            let mut v = members.clone();
            v.sort_unstable();
            stages.push((
                "M2 resigns".into(),
                format!("[{}]", v.join(",")),
                "M2",
                "out",
            ));
        } else {
            let why = sc.last.clone();
            sc.t.note(format!(
                "NOT_PRODUCIBLE: resign(M2) (ask::produce::resign, door Engine::put_edition2_statement): {why}"
            ));
        }
    }

    let order = sc.order.clone();
    // FORWARD, staged: read after each change.
    let b = fresh().await;
    let mut done: BTreeSet<Bytes> = BTreeSet::new();
    for (stage, expect_members, who, expect_in) in &stages {
        sc.offer_stage(&b, stage, &mut done).await;
        let got = sc.r_community(&b, &gid).await;
        sc.t.row(
            &format!("fwd[{stage}]:room_exists"),
            "federation_directory().lookup_community",
            "Some",
            &got,
            None,
        );
        let got = sc.r_members(&b, &gid).await;
        sc.t.row(
            &format!("fwd[{stage}]:members"),
            "Engine::active_community_members",
            expect_members,
            &got,
            None,
        );
        if !who.is_empty() {
            let who_iss = sc.w(who).pen.iss.clone();
            let got = sc.r_rooms_of(&b, &who_iss, &gid).await;
            sc.t.row(
                &format!("fwd[{stage}]:{who}_in_room"),
                "federation_directory().list_communities_for_member_active",
                expect_in,
                &got,
                None,
            );
        }
    }
    let _ = &m2;
    // REVERSED full carry (+ second offer): the final state.
    let rev = sc.carry(&order, true, "S4 reversed").await;
    let last = stages.last().expect("a stage").1.clone();
    let got = sc.r_community(&rev.eng, &gid).await;
    sc.t.row(
        "rev:room_exists",
        "federation_directory().lookup_community",
        "Some",
        &got,
        None,
    );
    let got = sc.r_members(&rev.eng, &gid).await;
    sc.t.row(
        "rev:members",
        "Engine::active_community_members",
        &last,
        &got,
        None,
    );

    // NEGATIVE: one of the two founders' statements carried.
    let founded_prefix: Vec<Bytes> = sc.snapshot("founded");
    let one_founder: Vec<Bytes> = founded_prefix
        .iter()
        .filter(|s| **s != room.f2_voice)
        .cloned()
        .collect();
    let neg = sc.carry(&one_founder, false, "S4 one founder").await;
    let got = sc.r_community(&neg.eng, &gid).await;
    sc.t.row(
        "neg_one_founder:room_exists",
        "federation_directory().lookup_community",
        "None",
        &got,
        None,
    );
    let got = sc.r_members(&neg.eng, &gid).await;
    sc.t.row(
        "neg_one_founder:members",
        "Engine::active_community_members",
        "[]|[](unknown community)",
        &got,
        None,
    );
    let f1_iss = sc.w("F1").pen.iss.clone();
    let got = sc.r_rooms_of(&neg.eng, &f1_iss, &gid).await;
    sc.t.row(
        "neg_one_founder:F1_in_room",
        "federation_directory().list_communities_for_member_active",
        "out",
        &got,
        None,
    );

    // NEGATIVE: a RIVAL founding of the same room id carried after the first.
    // Same founders, instant and nonce (the three the id covers), another name
    // and protocol; both founders sign it. It is signed, never offered to an
    // actor's door.
    let founders = [founder(sc.w("F1")), founder(sc.w("F2"))];
    let rival = found_room(
        &sc.w("F1").pen,
        &Founding {
            kind: GroupKind::Community,
            name: "rival",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "unanimous",
            founded_at_ms: room.founded_at,
            nonce: &[7u8; 32],
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("rival founding draft");
    if rival.group == gid {
        let r1 = sc.w("F1").eng.sign_draft(&rival.draft).await.expect("sign");
        let v2 = further_voice(&r1, &sc.w("F2").pen).expect("voice");
        let r2 = sc.w("F2").eng.sign_draft(&v2).await.expect("sign");
        sc.t.note(format!(
            "RIVAL founding: same id {gid}, row {} vs first {}",
            row_of(&r1).hex(),
            hex::encode(room.founding_row)
        ));
        let mut set = founded_prefix.clone();
        set.push(r1);
        set.push(r2);
        let neg = sc.carry(&set, false, "S4 rival founding").await;
        let got = sc.r_members(&neg.eng, &gid).await;
        sc.t.row(
            "neg_rival:members",
            "Engine::active_community_members",
            "[]|[](unknown community)",
            &got,
            Some((KNOWN_RIVAL, "[F1,F2]")),
        );
        let got = sc.r_rooms_of(&neg.eng, &f1_iss, &gid).await;
        sc.t.row(
            "neg_rival:F1_in_room",
            "federation_directory().list_communities_for_member_active",
            "out",
            &got,
            Some((KNOWN_RIVAL, "in")),
        );
    } else {
        sc.t.note(format!(
            "NOT_PRODUCIBLE: a rival founding of the SAME room id: found_room derived {} for the rival, not {gid}",
            rival.group
        ));
    }
    let _ = &room.f1_voice;
    sc.t.finish();
}

// ------------------------------------------------------------------- S5 chat

#[test]
fn s5_a_chat_row_in_the_room_and_its_authors_withdrawal() {
    big(s5);
}

async fn s5() {
    let mut sc = Scene::new("S5", &[("F1", 0x81), ("F2", 0x82)]).await;
    let room = found(&mut sc).await;
    let gid = room.gid.clone();
    let head = room.founding_row;
    let at = tick().await;
    let body = Value::Map(vec![(
        Value::Text("text".into()),
        Value::Text("hello room".into()),
    )]);
    let msg = content_row(
        &sc.w("F1").pen,
        "chat:message:v1",
        &body,
        &ContentFacts {
            kind: GroupKind::Community,
            group: &gid,
            head: &head,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: at,
        },
    )
    .expect("content row draft");
    let (msg_st, _) = sc
        .submit("F1", &msg, "content_row(chat:message:v1) by F1")
        .await;
    sc.sync("chat").await;
    let msg_row = row_of(&msg_st);
    let at = tick().await;
    let wd = content_withdraw(
        &sc.w("F1").pen,
        &Retraction {
            target_statement: &msg_st,
            head: &head,
            voice: RoomVoice::Public,
            asserted_at_ms: at,
        },
    )
    .expect("withdraw draft");
    sc.submit("F1", &wd, "content_withdraw by F1").await;
    sc.sync("withdraw").await;
    let order = sc.order.clone();
    let a_holds = is_held(&sc.a, &msg_st).await;
    sc.t.note(format!(
        "INFO A still holds the chat row's bytes after the withdrawal: {a_holds} (the old door's descent step); A holds {} statements, {} ever",
        order.len(),
        sc.ever.len()
    ));

    // FORWARD, staged: after the chat row, then after the withdrawal.
    let b = fresh().await;
    let mut done: BTreeSet<Bytes> = BTreeSet::new();
    for (stage, expect_state, expect_voices) in [
        ("chat", "Held", "1 voice(s)"),
        ("withdraw", "Withdrawn", "0 voice(s)"),
    ] {
        sc.offer_stage(&b, stage, &mut done).await;
        let got = sc.r_content_state(&b, &msg_row).await;
        sc.t.row(
            &format!("fwd[{stage}]:chat_row_state"),
            "withdrawn_content::held_row_state",
            expect_state,
            &got,
            None,
        );
        let got = sc.r_content_voices(&b, &msg_row).await;
        sc.t.row(
            &format!("fwd[{stage}]:chat_row_statements"),
            "federation_directory().edition2_voices",
            expect_voices,
            &got,
            None,
        );
        let got = sc.r_members(&b, &gid).await;
        sc.t.row(
            &format!("fwd[{stage}]:room_members"),
            "Engine::active_community_members",
            "[F1,F2]",
            &got,
            None,
        );
    }
    // REVERSED carry (+ second offer): every statement A held at any stage
    // (A's final set has no chat row, so it cannot show a withdrawal arriving
    // before its target), the withdrawal first.
    let ever = sc.ever.clone();
    let rev = sc.carry(&ever, true, "S5 reversed (ever held)").await;
    let got = sc.r_content_state(&rev.eng, &msg_row).await;
    sc.t.row(
        "rev:chat_row_state",
        "withdrawn_content::held_row_state",
        "Withdrawn",
        &got,
        None,
    );
    let got = sc.r_content_voices(&rev.eng, &msg_row).await;
    sc.t.row(
        "rev:chat_row_statements",
        "federation_directory().edition2_voices",
        "0 voice(s)",
        &got,
        None,
    );
    // NEGATIVE: the withdrawal carried without the message it names.
    let wd_only: Vec<Bytes> = order.iter().filter(|s| **s != msg_st).cloned().collect();
    let neg = sc
        .carry(&wd_only, false, "S5 withdrawal without its target")
        .await;
    let got = sc.r_content_state(&neg.eng, &msg_row).await;
    sc.t.row(
        "neg_no_target:chat_row_state",
        "withdrawn_content::held_row_state",
        "NotHeld",
        &got,
        None,
    );
    sc.t.finish();
}
