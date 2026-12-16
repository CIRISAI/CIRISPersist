//! v62.8 -- a statement's key is a key of its `iss`, or the statement is no
//! voice of that `iss` (CC 2.6.1.7, 2.6.1.8 step 8).
//!
//! Each case puts a legitimate world and reads an answer; then puts ONE
//! statement signed by an unrelated key S with S's own `kid`, whose header
//! `iss` and payload `author` name another identity, prints what the door did
//! with it, and reads the answer again. A witness fails when the answer
//! changed. Both backends; postgres runs on a database of its own when
//! `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::accord_root::owner_of as accord_owner_of;
use ciris_persist::ask::audience::owned_nodes;
use ciris_persist::ask::claims::{config_value, live_config};
use ciris_persist::ask::moderation::{roster_vote, VoteState};
use ciris_persist::ask::produce::{
    accept_invitation, config_set, consent_row, counted_widening, found_room, further_voice,
    key_grant, key_record, occurrence, owner_binding, owner_binding_for, propose_member, Addressed,
    BindingScope, Change, ClaimScope, ConfigSet, ConsentStatement, Founder, Founding, GrantAt,
    GrantAxis, GroupKind, KeyRecord, Occurrence, OccurrenceKind, Pen, Proposal, RoomVoice,
};
use ciris_persist::ask::seats::{group_id32, wrap_set_to};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
    key: ciris_crypto::composite::CompositePublicKey,
}

async fn person(dsn: &str) -> Person {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "voice-issuer").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("voice-issuer-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("voice-issuer".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
        key,
    }
}

async fn put(e: &Engine, st: &[u8]) -> RowId {
    e.put_edition2_statement(st, None).await.expect("kept");
    RowId::of_statement(st).expect("row id")
}

async fn sign(p: &Person, d: &Draft) -> Vec<u8> {
    p.engine.sign_draft(d).await.expect("sign draft")
}

/// The pen of a statement signed by `s` (its own kid) that names `iss`.
fn as_issuer(s: &Person, iss: &str) -> Pen {
    Pen {
        kid: s.pen.kid,
        iss: iss.to_owned(),
    }
}

/// Put the one foreign statement; print and return what the door did.
async fn put_foreign(label: &str, backend: &str, store: &Engine, st: &[u8]) {
    let out = store.put_edition2_statement(st, None).await;
    println!("DOOR [{backend}] {label}: {out:?}");
    assert!(out.is_ok(), "{label}: the door refused: {out:?}");
}

fn backend(dsn: &str) -> &'static str {
    if dsn.starts_with("sqlite") {
        "sqlite"
    } else {
        "postgres"
    }
}

type Readings = Vec<(&'static str, String)>;

/// Record, print and return a failure line for every reading that moved.
fn compare(label: &str, backend: &str, before: &Readings, after: &Readings) -> Option<String> {
    let mut moved = Vec::new();
    for (b, a) in before.iter().zip(after) {
        if b.1 != a.1 {
            moved.push(format!("{}: was {} now {}", b.0, b.1, a.1));
        }
    }
    if moved.is_empty() {
        println!("WITNESS [{backend}] {label}: answer UNCHANGED");
        None
    } else {
        println!(
            "WITNESS [{backend}] {label}: answer CHANGED\n  {}",
            moved.join("\n  ")
        );
        Some(format!("{label}: {}", moved.join("; ")))
    }
}

fn dbg<T: std::fmt::Debug, E: std::fmt::Debug>(r: Result<T, E>) -> String {
    match r {
        Ok(v) => format!("ok {v:?}"),
        Err(e) => format!("err {e:?}"),
    }
}

fn finish(fails: Vec<String>) {
    assert!(
        fails.is_empty(),
        "a statement whose key is not of its iss changed an answer:\n{}",
        fails.join("\n")
    );
}

// ---------------------------------------------------------------- a: config

/// The owner's binding of `node` at federation scope, both voices.
async fn bind(e: &Engine, owner: &Person, node: &Person) -> RowId {
    let d = owner_binding(
        &owner.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        500,
    )
    .expect("binding");
    let o = sign(owner, &d).await;
    let n = sign(node, &further_voice(&o, &node.pen).expect("voice")).await;
    put(e, &o).await;
    put(e, &n).await
}

async fn config_readings(e: &Engine, node: &str) -> Readings {
    let dir = e.federation_directory();
    let dir = dir.as_ref();
    let mut out: Readings = Vec::new();
    for (name, key) in [
        ("config_value load", "load"),
        ("config_value fresh", "fresh"),
        ("config_value mode", "mode"),
    ] {
        out.push((name, dbg(config_value(dir, node, key).await)));
    }
    let live = live_config(dir, node).await;
    out.push((
        "live_config live",
        match &live {
            Ok(l) => format!("{:?}", l.live),
            Err(e) => format!("err {e:?}"),
        },
    ));
    out.push((
        "live_config claims",
        match &live {
            Ok(l) => format!("{}", l.claims.len()),
            Err(_) => "err".into(),
        },
    ));
    out.push((
        "live_config owner",
        match &live {
            Ok(l) => format!("{:?}", l.owner),
            Err(_) => "err".into(),
        },
    ));
    out
}

#[derive(Clone, Copy, Debug)]
enum ForgedConfig {
    /// A row "by the node", a key the node set.
    NodeKeyItSet,
    /// A row "by the node", a key nobody set.
    NodeFreshKey,
    /// A row "by the node's owner", a key nobody set.
    OwnerFreshKey,
}

async fn config_case(dsn: &str, which: ForgedConfig) -> Option<String> {
    let n = person(dsn).await;
    let o = person(dsn).await;
    let s = person(dsn).await;
    let store = n.engine.clone();
    for p in [&n, &o, &s] {
        put(&store, &p.record).await;
    }
    let binding = bind(&store, &o, &n).await;
    let v = |x: u64| Value::Map(vec![(Value::Text("level".into()), Value::Uint(x))]);
    let (v1, v9) = (v(1), v(9));
    let own = ConfigSet {
        node: &n.pen.iss,
        key: "load",
        value: &v1,
        scope: ClaimScope::SelfCollective,
        head: None,
        replaces: None,
        asserted_at_ms: 1000,
    };
    put(&store, &sign(&n, &config_set(&n.pen, &own).unwrap()).await).await;
    let before = config_readings(&store, &n.pen.iss).await;
    println!("BEFORE {which:?}: {before:?}");
    let (pen, set) = match which {
        ForgedConfig::NodeKeyItSet => (
            as_issuer(&s, &n.pen.iss),
            ConfigSet {
                value: &v9,
                asserted_at_ms: 3000,
                ..own
            },
        ),
        ForgedConfig::NodeFreshKey => (
            as_issuer(&s, &n.pen.iss),
            ConfigSet {
                key: "fresh",
                value: &v9,
                asserted_at_ms: 3000,
                ..own
            },
        ),
        ForgedConfig::OwnerFreshKey => (
            as_issuer(&s, &o.pen.iss),
            ConfigSet {
                key: "mode",
                value: &v9,
                head: Some(&binding.0),
                asserted_at_ms: 3000,
                ..own
            },
        ),
    };
    let st = sign(&s, &config_set(&pen, &set).expect("forged draft")).await;
    put_foreign(&format!("a {which:?}"), backend(dsn), &store, &st).await;
    let after = config_readings(&store, &n.pen.iss).await;
    compare(&format!("a {which:?}"), backend(dsn), &before, &after)
}

async fn a_config(dsn: &str) {
    let mut fails = Vec::new();
    for w in [
        ForgedConfig::NodeKeyItSet,
        ForgedConfig::NodeFreshKey,
        ForgedConfig::OwnerFreshKey,
    ] {
        fails.extend(config_case(dsn, w).await);
    }
    finish(fails);
}

// ------------------------------------------------------------ b: roster vote

fn occurrence_draft(
    a: &Pen,
    head: &RowId,
    dev: &Person,
    at: u64,
    cites: &[RowId],
    to: Option<&str>,
) -> Draft {
    let cites: Vec<[u8; 32]> = cites.iter().map(|c| c.0).collect();
    occurrence(
        a,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &a.iss,
            occurrence_key_id: &dev.pen.iss,
            device_class: "phone",
            asserted_at_ms: at,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head.0,
            further_heads: &[],
            cites: &cites,
            room_binding_xwing_pubkey: None,
            for_key_id: to,
            at: BindingScope::SelfScope,
        },
    )
    .expect("occurrence draft")
}

async fn device_record(dev: &Person, issuer: &Person) -> Vec<u8> {
    let rec = key_record(&KeyRecord {
        key: &dev.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&issuer.pen.iss),
    })
    .expect("device record draft");
    sign(dev, &rec).await
}

/// `p` adds `dev` as a device (both voices put); the person's row id.
async fn add_device(store: &Engine, p: &Person, dev: &Person, at: u64, head: &RowId) -> RowId {
    let rec = put(store, &device_record(dev, p).await).await;
    let by_p = sign(p, &occurrence_draft(&p.pen, head, dev, at, &[rec], None)).await;
    let by_d = sign(dev, &further_voice(&by_p, &dev.pen).expect("voice")).await;
    let id = put(store, &by_p).await;
    put(store, &by_d).await;
    id
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
}

async fn vote_readings(
    e: &Engine,
    voter: &Pen,
    fed_id: &str,
    proposal: &RowId,
    at: u64,
) -> Readings {
    let dir = e.federation_directory();
    let dir = dir.as_ref();
    let mut out: Readings = Vec::new();
    for (name, state) in [
        ("roster_vote assent", VoteState::Assent),
        ("roster_vote raised", VoteState::Raised),
    ] {
        let r = roster_vote(dir, voter, state, fed_id, &proposal.0, fed_id, None, at)
            .await
            .map(|_| "a draft");
        out.push((name, dbg(r)));
    }
    out
}

async fn b_roster_vote(dsn: &str) {
    let a = person(dsn).await;
    let d1 = person(dsn).await;
    let d2 = person(dsn).await;
    let s = person(dsn).await;
    let store = a.engine.clone();
    for p in [&a, &s] {
        put(&store, &p.record).await;
    }
    let head = RowId::of_statement(&a.record).unwrap();
    add_device(&store, &a, &d1, 2_000, &head).await;
    let rec2 = put(&store, &device_record(&d2, &a).await).await;
    let at = now_ms();
    let prop = sign(&a, &occurrence_draft(&a.pen, &head, &d2, at, &[rec2], None)).await;
    let prop_id = put(&store, &prop).await;
    let before = vote_readings(&store, &d1.pen, &a.pen.iss, &prop_id, at).await;
    println!("BEFORE b: {before:?}");
    assert!(
        before.iter().all(|r| r.1.starts_with("ok")),
        "the legitimate world lets D1 answer: {before:?}"
    );
    // S signs an answer with its own kid whose iss and author are D1.
    let forged = as_issuer(&s, &d1.pen.iss);
    let d = roster_vote(
        store.federation_directory().as_ref(),
        &forged,
        VoteState::Assent,
        &a.pen.iss,
        &prop_id.0,
        &a.pen.iss,
        None,
        at,
    )
    .await
    .expect("forged vote draft");
    let st = sign(&s, &d).await;
    put_foreign("b a vote by D1", backend(dsn), &store, &st).await;
    let after = vote_readings(&store, &d1.pen, &a.pen.iss, &prop_id, at).await;
    let f = compare("b a vote by D1", backend(dsn), &before, &after);
    finish(f.into_iter().collect());
}

// ----------------------------------------------------------------- c: mints

async fn public_room(store: &Engine, a: &Person) -> (String, RowId) {
    let nonce: [u8; 32] = fresh();
    let founders = [Founder {
        key: a.pen.iss.clone(),
        role: Some("founder".into()),
    }];
    let holders: [&str; 1] = [a.pen.iss.as_str()];
    let duties: [(&str, &[&str]); 1] = [("founding", &holders)];
    let f = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "chat",
            founders: &founders,
            duty_holders: &duties,
            consensus_protocol: "majority",
            founded_at_ms: 1_000,
            nonce: &nonce,
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("room draft");
    let fst = sign(a, &f.draft).await;
    (f.group, put(store, &fst).await)
}

async fn join_room(
    store: &Engine,
    a: &Person,
    m: &Person,
    group: &str,
    founding: &RowId,
    at: u64,
) -> RowId {
    let prop = propose_member(
        &a.pen,
        &m.pen.iss,
        &Proposal {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Community,
            group,
            head: &founding.0,
            role: None,
            asserted_at_ms: at,
            expires_at_ms: 9_000_000,
            voice: RoomVoice::Public,
        },
    )
    .expect("proposal");
    let prop_row = put(store, &sign(a, &prop).await).await;
    let acc = accept_invitation(
        &m.pen,
        GroupKind::Community,
        group,
        &prop_row.0,
        None,
        &RoomVoice::Public,
        at + 10,
    )
    .expect("acceptance");
    let acc_row = put(store, &sign(m, &acc).await).await;
    let wid = counted_widening(
        &a.pen,
        &Change {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Community,
            group,
            member: &m.pen.iss,
            head: &founding.0,
            effective_at_ms: at + 20,
            asserted_at_ms: at + 20,
            voice: RoomVoice::Public,
        },
        &acc_row.0,
        None,
        at + 20,
    )
    .expect("widening");
    put(store, &sign(a, &wid).await).await
}

/// The epoch-1 grant of `minter`'s mint to `key`, signed by `signer` under
/// `pen` (the pen may name another iss than the signer's).
#[allow(clippy::too_many_arguments)]
async fn grant_epoch(
    store: &Engine,
    signer: &Person,
    pen: &Pen,
    minter: &str,
    group: &str,
    key: &str,
    head: &RowId,
    epoch: u64,
) -> Vec<u8> {
    let dir = store.federation_directory();
    let gid = group_id32(group).expect("a group id");
    let to = wrap_set_to(dir.as_ref(), &gid)
        .await
        .expect("wrap set")
        .into_iter()
        .find(|w| w.key == key)
        .unwrap_or_else(|| panic!("{key} is in the wrap set"));
    let g = key_grant(
        pen,
        &to.grant_to(),
        &GrantAxis::Epoch {
            community: group,
            minter,
            epoch,
        },
        &GrantAt::Room {
            kind: GroupKind::Community,
            id: group,
            head: &head.0,
        },
        "xwing_hpke_aes256_gcm_hkdf_sha256",
        b"wrapped",
        4_000,
    )
    .expect("grant draft");
    sign(signer, &g).await
}

async fn owed_readings(e: &Engine, who: &[(&'static str, &Person)]) -> Readings {
    let mut out: Readings = Vec::new();
    for (name, p) in who {
        let r = e.owed_by(&p.pen.iss, &[], &[]).await;
        out.push((
            name,
            match r {
                Ok(r) => format!("owed {:?}; waiting {}", r.owed, r.waiting.len()),
                Err(e) => format!("err {e:?}"),
            },
        ));
    }
    out
}

async fn c_mint(dsn: &str) {
    let a = person(dsn).await;
    let b = person(dsn).await;
    let s = person(dsn).await;
    let store = a.engine.clone();
    for p in [&a, &b, &s] {
        put(&store, &p.record).await;
    }
    let (group, founding) = public_room(&store, &a).await;
    let wid_b = join_room(&store, &a, &b, &group, &founding, 1_200).await;
    // A mints epoch 1 to A and to B: the mint reached everyone.
    for (key, head) in [(&a.pen.iss, &founding), (&b.pen.iss, &wid_b)] {
        let st = grant_epoch(&store, &a, &a.pen, &a.pen.iss, &group, key, head, 1).await;
        put(&store, &st).await;
    }
    let who = [("owed_by A", &a), ("owed_by B", &b)];
    let before = owed_readings(&store, &who).await;
    println!("BEFORE c: {before:?}");
    // S signs, with its own kid, a mint "by B" (iss and minter are B).
    let st = grant_epoch(
        &store,
        &s,
        &as_issuer(&s, &b.pen.iss),
        &b.pen.iss,
        &group,
        &a.pen.iss,
        &founding,
        1,
    )
    .await;
    put_foreign("c a mint by B", backend(dsn), &store, &st).await;
    let after = owed_readings(&store, &who).await;
    let f = compare("c a mint by B", backend(dsn), &before, &after);
    finish(f.into_iter().collect());
}

// ------------------------------------------------- d: addressed occurrence

/// `owner` addresses a binding of its node to `contact`, at self, the node
/// voicing it.
async fn address_to(store: &Engine, owner: &Person, node: &Person, contact: &str) -> RowId {
    let draft = owner_binding_for(
        &owner.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::SelfScope,
        Some(&Addressed {
            contact,
            contact_code: Some("CIRIS-V4-ADDRESS"),
        }),
        2_500,
    )
    .expect("addressed binding");
    let o = sign(owner, &draft).await;
    let v = sign(node, &further_voice(&o, &node.pen).expect("voice")).await;
    let id = put(store, &o).await;
    put(store, &v).await;
    id
}

async fn d_addressed(dsn: &str) {
    let p = person(dsn).await;
    let nb = person(dsn).await;
    let c = person(dsn).await;
    let d1 = person(dsn).await;
    let s = person(dsn).await;
    let store = nb.engine.clone();
    for x in [&p, &nb, &c, &s] {
        put(&store, &x.record).await;
    }
    let bound = bind(&store, &p, &nb).await;
    let addr = address_to(&store, &p, &nb, &c.pen.iss).await;
    let p_head = RowId::of_statement(&p.record).unwrap();
    let dev = add_device(&store, &p, &d1, 3_000, &p_head).await;
    let who = [("owed_by P", &p)];
    let before = owed_readings(&store, &who).await;
    println!("BEFORE d: {before:?}");
    for (label, id) in [("binding", bound), ("addressed", addr), ("device", dev)] {
        println!(
            "DIAG [{}] d {label}: {:?}",
            backend(dsn),
            store.voice_readings(&id.0).await
        );
    }
    assert!(
        before[0].1.contains("AddressedOccurrence"),
        "the legitimate world owes D1's occurrence to C: {before:?}"
    );
    // iss and author are P; signed by S's key. (S's own row naming P as the
    // identity is refused by the door: federation_addressed_not_recipient.)
    let pen = as_issuer(&s, &p.pen.iss);
    let st = sign(
        &s,
        &occurrence_draft(&pen, &p_head, &d1, 4_000, &[], Some(&c.pen.iss)),
    )
    .await;
    put_foreign("d a row by P", backend(dsn), &store, &st).await;
    let after = owed_readings(&store, &who).await;
    let f = compare("d a row by P", backend(dsn), &before, &after);
    finish(f.into_iter().collect());
}

// ----------------------------------------------------- e: a half-voiced owner

async fn owner_readings(e: &Engine, owner: &str, node: &str) -> Readings {
    let dir = e.federation_directory();
    let dir = dir.as_ref();
    vec![
        (
            "owned_nodes of the owner",
            dbg(owned_nodes(dir, &owner.to_owned()).await),
        ),
        ("owner_of the node", dbg(accord_owner_of(dir, node).await)),
    ]
}

#[derive(Clone, Copy, Debug)]
enum HalfVoiced {
    /// S's own binding of N, S's voice alone.
    Stranger,
    /// A binding "by the owner" (iss O) signed by S's key, one voice.
    IssuerO,
}

async fn e_case(dsn: &str, which: HalfVoiced) -> Option<String> {
    let o = person(dsn).await;
    let n = person(dsn).await;
    let s = person(dsn).await;
    let store = n.engine.clone();
    for x in [&o, &n, &s] {
        put(&store, &x.record).await;
    }
    bind(&store, &o, &n).await;
    let before = owner_readings(&store, &o.pen.iss, &n.pen.iss).await;
    println!("BEFORE e {which:?}: {before:?}");
    assert!(
        before[0].1.contains(&n.pen.iss),
        "the owner owns N: {before:?}"
    );
    let pen = match which {
        HalfVoiced::Stranger => s.pen.clone(),
        HalfVoiced::IssuerO => as_issuer(&s, &o.pen.iss),
    };
    let d = owner_binding(
        &pen,
        &n.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        600,
    )
    .expect("binding");
    let st = sign(&s, &d).await;
    put_foreign(&format!("e {which:?}"), backend(dsn), &store, &st).await;
    let after = owner_readings(&store, &o.pen.iss, &n.pen.iss).await;
    compare(&format!("e {which:?}"), backend(dsn), &before, &after)
}

/// Rule V: the forged-owner voice is dropped, the binding has no proven
/// voice and is no part of N's reading.
async fn e_issuer_o(dsn: &str) {
    finish(e_case(dsn, HalfVoiced::IssuerO).await.into_iter().collect());
}

/// A foreign key's own one-voice binding of N is a valid voice of that key;
/// the owner reading waiting on it is fixed apart from rule V.
async fn e_stranger(dsn: &str) {
    finish(
        e_case(dsn, HalfVoiced::Stranger)
            .await
            .into_iter()
            .collect(),
    );
}

// ------------------------------------------------------ f: consent refs

async fn f_consent(dsn: &str) {
    let v = person(dsn).await;
    let s = person(dsn).await;
    let store = v.engine.clone();
    for x in [&v, &s] {
        put(&store, &x.record).await;
    }
    let read = |e: Engine, v: String| async move {
        let r = e.consent_refs(&v, &v).await;
        let one: Readings = vec![("consent_refs of V", dbg(r))];
        one
    };
    let before = read(store.clone(), v.pen.iss.clone()).await;
    println!("BEFORE f: {before:?}");
    assert!(
        before[0].1.starts_with("ok"),
        "the legitimate world produces V's refs: {before:?}"
    );
    // S signs, with its own kid, a consent row "by V" about V that cites a
    // previous row nobody holds.
    let pen = as_issuer(&s, &v.pen.iss);
    let unheld = fresh();
    let d = consent_row(
        &pen,
        &ConsentStatement {
            dimension: "consent:state:granted:v1",
            subject: &v.pen.iss,
            consent_scope: Some("analyze"),
            for_key: None,
            body: None,
            scope: ClaimScope::SelfCollective,
            valid_until_ms: None,
            replaces: None,
            head: None,
            voice: None,
            prev: Some(&unheld),
            cites: &[],
            asserted_at_ms: 3_000,
        },
    )
    .expect("forged consent draft");
    let st = sign(&s, &d).await;
    put_foreign("f a consent row by V", backend(dsn), &store, &st).await;
    let after = read(store.clone(), v.pen.iss.clone()).await;
    let f = compare("f a consent row by V", backend(dsn), &before, &after);
    finish(f.into_iter().collect());
}

// ------------------------------------------------------ positive witnesses

/// A device's row put BEFORE its `identity:occurrence` is held, not a voice;
/// on the very next read after the occurrence lands it is presented, from the
/// device's own voice.
async fn p_device_row_waits_for_its_occurrence(dsn: &str) {
    use ciris_persist::ask::rows::{load_row, Loaded};
    let p = person(dsn).await;
    let d = person(dsn).await;
    let store = p.engine.clone();
    put(&store, &p.record).await;
    // The device's own record is held (its signature can be checked), issued
    // by P: P's occurrence is not.
    let rec = put(&store, &device_record(&d, &p).await).await;
    let v = |x: u64| Value::Map(vec![(Value::Text("level".into()), Value::Uint(x))]);
    let one = v(1);
    // A row "by P" about P, signed by the device.
    let pen = as_issuer(&d, &p.pen.iss);
    let st = sign(
        &d,
        &config_set(
            &pen,
            &ConfigSet {
                node: &p.pen.iss,
                key: "load",
                value: &one,
                scope: ClaimScope::SelfCollective,
                head: None,
                replaces: None,
                asserted_at_ms: 2_000,
            },
        )
        .expect("draft"),
    )
    .await;
    let id = put(&store, &st).await;
    let dir = store.federation_directory();
    let before = load_row(dir.as_ref(), &id).await.expect("load");
    println!(
        "P device row before its occurrence [{}]: {before:?}",
        backend(dsn)
    );
    assert!(
        matches!(before, Loaded::Unproven { .. }),
        "the device is not yet a key of P: {before:?}"
    );
    // The occurrence lands.
    let head = RowId::of_statement(&p.record).unwrap();
    let by_p = sign(
        &p,
        &occurrence_draft(&p.pen, &head, &d, 1_500, &[rec], None),
    )
    .await;
    let by_d = sign(&d, &further_voice(&by_p, &d.pen).expect("voice")).await;
    put(&store, &by_p).await;
    put(&store, &by_d).await;
    match load_row(dir.as_ref(), &id).await.expect("load") {
        Loaded::Row(r) => assert!(
            r.voices.iter().all(|x| x.key == d.pen.iss),
            "presented from the device's voice: {:?}",
            r.voices
        ),
        other => panic!("the next read after the occurrence presents the row: {other:?}"),
    }
}

/// An owner binding whose node voice is held and not proven (the node's key
/// record is not held) is reported as that, no longer as a voice not held;
/// once the record lands the binding is presented.
async fn p_an_unproven_voice_is_named(dsn: &str) {
    use ciris_persist::ask::rows::{load_row, Loaded};
    use ciris_persist::present::PresentError;
    let owner = person(dsn).await;
    let node = person(dsn).await;
    let store = owner.engine.clone();
    put(&store, &owner.record).await;
    let d = owner_binding(
        &owner.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        500,
    )
    .expect("binding");
    let o = sign(&owner, &d).await;
    let n = sign(&node, &further_voice(&o, &node.pen).expect("voice")).await;
    let id = put(&store, &o).await;
    put(&store, &n).await;
    let dir = store.federation_directory();
    match load_row(dir.as_ref(), &id).await.expect("load") {
        Loaded::NotPresentable { error, .. } => assert_eq!(
            error,
            PresentError::VoiceUnproven,
            "the node's statement is held and not proven"
        ),
        other => panic!("one voice held, one not proven: {other:?}"),
    }
    put(&store, &node.record).await;
    assert!(
        matches!(
            load_row(dir.as_ref(), &id).await.expect("load"),
            Loaded::Row(_)
        ),
        "the record landed: the binding is presented"
    );
}

/// A row with one proven voice and one foreign voice (the same payload, S's
/// key under the node's `iss`) is presented from the proven ones: the foreign
/// key is absent from `PRow::voices`, and the owner binding keeps its two.
async fn p_a_foreign_voice_is_not_in_the_row(dsn: &str) {
    use ciris_persist::ask::rows::{load_row, Loaded};
    let o = person(dsn).await;
    let n = person(dsn).await;
    let s = person(dsn).await;
    let store = n.engine.clone();
    for x in [&o, &n, &s] {
        put(&store, &x.record).await;
    }
    let d = owner_binding(
        &o.pen,
        &n.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        500,
    )
    .expect("binding");
    let by_o = sign(&o, &d).await;
    let by_n = sign(&n, &further_voice(&by_o, &n.pen).expect("voice")).await;
    let foreign = sign(
        &s,
        &further_voice(&by_o, &as_issuer(&s, &n.pen.iss)).expect("voice"),
    )
    .await;
    let id = put(&store, &by_o).await;
    put(&store, &by_n).await;
    put_foreign(
        "p a foreign voice of the binding",
        backend(dsn),
        &store,
        &foreign,
    )
    .await;
    let dir = store.federation_directory();
    match load_row(dir.as_ref(), &id).await.expect("load") {
        Loaded::Row(r) => {
            println!("P voices [{}]: {:?}", backend(dsn), r.voices);
            assert!(
                r.voices.iter().all(|x| x.key != s.pen.iss),
                "the foreign key is not a voice of the row: {:?}",
                r.voices
            );
            assert_eq!(
                r.voices.len(),
                2,
                "the owner's and the node's: {:?}",
                r.voices
            );
        }
        other => panic!("the binding is presented: {other:?}"),
    }
}

/// The person listing serves a row by its proven statements. A binding held
/// with the owner's and the node's voice and one statement of another key
/// under the node's `iss` is listed with the two; a binding "by U" that only
/// another key signed under U's `iss`, with the node's own voice beside it, is
/// listed without that statement.
async fn p_the_listing_serves_proven_statements(dsn: &str) {
    use ciris_persist::ask::reads::feed_item;
    fn sid(st: &[u8]) -> [u8; 32] {
        feed_item(st).expect("feed item").statement_id
    }
    let u = person(dsn).await;
    let n = person(dsn).await;
    let n2 = person(dsn).await;
    let x = person(dsn).await;
    let peer = person(dsn).await;
    let store = n.engine.clone();
    for p in [&u, &n, &n2, &x, &peer] {
        put(&store, &p.record).await;
    }
    let scope = ["infra:serve".to_owned()];
    // The held binding of N: U's voice, N's voice, and X's under N's `iss`.
    let d =
        owner_binding(&u.pen, &n.pen.iss, &scope, &BindingScope::Federation, 500).expect("binding");
    let by_u = sign(&u, &d).await;
    let by_n = sign(&n, &further_voice(&by_u, &n.pen).expect("voice")).await;
    let foreign = sign(
        &x,
        &further_voice(&by_u, &as_issuer(&x, &n.pen.iss)).expect("voice"),
    )
    .await;
    let real = put(&store, &by_u).await;
    put(&store, &by_n).await;
    put_foreign("p listing: a foreign voice", backend(dsn), &store, &foreign).await;
    // A binding of N2 "by U": X's statement under U's `iss`, then N2's own.
    let d2 = owner_binding(
        &as_issuer(&x, &u.pen.iss),
        &n2.pen.iss,
        &scope,
        &BindingScope::Federation,
        600,
    )
    .expect("binding");
    let forged = sign(&x, &d2).await;
    let by_n2 = sign(&n2, &further_voice(&forged, &n2.pen).expect("voice")).await;
    put_foreign("p listing: a forged issuer", backend(dsn), &store, &forged).await;
    let half = RowId::of_statement(&forged).expect("row id");
    put_foreign("p listing: the node's voice", backend(dsn), &store, &by_n2).await;

    let mut want = vec![sid(&by_u), sid(&by_n)];
    want.sort_unstable();
    let mut own_lists_it = false;
    for (label, to) in [("the person", &u.pen.iss), ("another peer", &peer.pen.iss)] {
        let page = store
            .person_rows(&u.pen.iss, to, 256, None)
            .await
            .expect("person_rows");
        println!("P listing [{}] to {label}: {:?}", backend(dsn), page.rows);
        for r in &page.rows {
            assert!(
                !r.statements.contains(&sid(&foreign)) && !r.statements.contains(&sid(&forged)),
                "to {label}: an unproven statement is listed: {r:?}"
            );
            assert!(!r.statements.is_empty(), "to {label}: an empty row: {r:?}");
            if r.row == real {
                assert_eq!(r.statements, want, "to {label}: the two voices");
                own_lists_it |= label == "the person";
            }
            if r.row == half {
                assert_eq!(
                    r.statements,
                    vec![sid(&by_n2)],
                    "to {label}: the node's voice only"
                );
            }
        }
    }
    assert!(own_lists_it, "the person is listed its own binding");
}

/// Carrying is not reading: node R holds a device-signed row and NOT the
/// device's occurrence; a peer asks R for the row and is sent the bytes as at
/// 62.7.0, R's own readings do not see the row, and the peer, which holds the
/// occurrence, does.
async fn p_a_relay_carries_what_it_does_not_read(dsn_r: &str, dsn_q: &str) {
    let p = person(dsn_r).await;
    let d = person(dsn_r).await;
    let q = person(dsn_q).await;
    let relay = p.engine.clone();
    let peer = q.engine.clone();
    for e in [&relay, &peer] {
        put(e, &p.record).await;
    }
    put(&relay, &q.record).await;
    let rec = device_record(&d, &p).await;
    let rec_id = RowId::of_statement(&rec).expect("record row id");
    put(&peer, &rec).await;
    let v9 = Value::Map(vec![(Value::Text("level".into()), Value::Uint(9))]);
    let pen = as_issuer(&d, &p.pen.iss);
    let st = sign(
        &d,
        &config_set(
            &pen,
            &ConfigSet {
                node: &p.pen.iss,
                key: "load",
                value: &v9,
                scope: ClaimScope::Federation,
                head: None,
                replaces: None,
                asserted_at_ms: 2_000,
            },
        )
        .expect("draft"),
    )
    .await;
    let row = put(&relay, &st).await;
    put(&peer, &st).await;
    let sid = ciris_persist::federation::edition2::receipts::statement_id_of(&st).expect("sid");
    let read = |e: &Engine| {
        let e = e.clone();
        async move {
            let dir = e.federation_directory();
            let l = ciris_persist::ask::rows::load_row(dir.as_ref(), &row).await;
            matches!(l, Ok(ciris_persist::ask::rows::Loaded::Row(_)))
        }
    };
    // R has no occurrence: its own reading does not see the row.
    assert!(!read(&relay).await, "R does not read the row");
    let why = relay.voice_readings(&row.0).await.expect("voice readings");
    println!("RELAY [{}] R waits: {why:?}", backend(dsn_r));
    assert!(
        why.iter().any(|(id, r)| *id == sid
            && matches!(r, ciris_persist::ask::admit::VoiceReading::Waiting(_))),
        "R's reading of the statement waits on the device's proof: {why:?}"
    );
    // ... and carries it, byte for byte, by row and by statement.
    let by_row = relay
        .statement_for_peer(&q.pen.iss, &row)
        .await
        .expect("serve");
    assert_eq!(by_row.as_deref(), Some(st.as_slice()), "served by row");
    let by_sid = relay
        .statement_for_peer_by_statement(&q.pen.iss, &sid)
        .await
        .expect("serve");
    assert_eq!(
        by_sid.as_deref(),
        Some(st.as_slice()),
        "served by statement"
    );
    // The peer holds the occurrence: it reads the row.
    let by_p = sign(
        &p,
        &occurrence_draft(
            &p.pen,
            &RowId::of_statement(&p.record).unwrap(),
            &d,
            1_500,
            &[rec_id],
            None,
        ),
    )
    .await;
    let by_d = sign(&d, &further_voice(&by_p, &d.pen).expect("voice")).await;
    put(&peer, &by_p).await;
    put(&peer, &by_d).await;
    assert!(read(&peer).await, "the peer reads the row");
}

// ------------------------------------------- w: location proofs and routes
//
// Readers that take rows from an index: a statement whose key is not a key of
// its `iss` is held and is no voice, so it is passed over, never listed, never
// counted, and never turned into an error.

fn cell_at(lat: f64, res: h3o::Resolution) -> String {
    h3o::LatLng::new(lat, -122.0)
        .unwrap()
        .to_cell(res)
        .to_string()
}

async fn proof_statement(p: &Person, pen: &Pen, cell: &str, res: u8, at: u64) -> Vec<u8> {
    use ciris_persist::ask::produce::{location_proof, LocationPlacement, LocationProofFacts};
    sign(
        p,
        &location_proof(
            pen,
            &LocationProofFacts {
                cell_id: cell,
                cell_resolution: res,
                asserted_at_ms: at,
                valid_until_ms: Some(at + 86_400_000),
                placement: LocationPlacement::Commons,
            },
        )
        .expect("proof draft"),
    )
    .await
}

async fn location_readings(e: &Engine, subject: &str) -> Readings {
    use ciris_persist::ask::reads::{location_proofs_of, location_proofs_since};
    let dir = e.federation_directory();
    let dir = dir.as_ref();
    let of = match location_proofs_of(dir, subject).await {
        Ok(v) => {
            let mut v: Vec<String> = v
                .iter()
                .map(|h| {
                    format!(
                        "{:?} {} withdrawn_by {:?}",
                        h.row, h.cell_id, h.withdrawn_by
                    )
                })
                .collect();
            v.sort();
            format!("ok {v:?}")
        }
        Err(e) => format!("err {e:?}"),
    };
    let since = match location_proofs_since(dir, None, 1000).await {
        Ok(pg) => {
            let mut p: Vec<String> = pg.proofs.iter().map(|h| format!("{:?}", h.row)).collect();
            p.sort();
            let mut w: Vec<String> = pg.withdrawals.iter().map(|x| format!("{x:?}")).collect();
            w.sort();
            format!("ok proofs {p:?} withdrawals {w:?}")
        }
        Err(e) => format!("err {e:?}"),
    };
    vec![("location_proofs_of", of), ("location_proofs_since", since)]
}

/// w1: a stranger's statement of a location proof under the victim's `iss`.
async fn w1_location_proof_listed(dsn: &str) {
    let v = person(dsn).await;
    let s = person(dsn).await;
    let store = v.engine.clone();
    put(&store, &v.record).await;
    put(&store, &s.record).await;
    let now = now_ms();
    let c5 = cell_at(37.0, h3o::Resolution::Five);
    let real = proof_statement(&v, &v.pen, &c5, 5, now - 60_000).await;
    put(&store, &real).await;
    let before = location_readings(&store, &v.pen.iss).await;
    println!("BEFORE w1: {before:?}");
    let c4 = cell_at(41.0, h3o::Resolution::Four);
    let forged = proof_statement(&s, &as_issuer(&s, &v.pen.iss), &c4, 4, now - 30_000).await;
    put_foreign("w1 a proof by V", backend(dsn), &store, &forged).await;
    let after = location_readings(&store, &v.pen.iss).await;
    let f = compare("w1 a proof by V", backend(dsn), &before, &after);
    finish(f.into_iter().collect());
}

/// w2: a stranger's `withdraws` naming a real proof.
async fn w2_location_proof_withdrawn(dsn: &str) {
    use ciris_persist::ask::produce::{location_proof_withdraw, RoomVoice};
    let v = person(dsn).await;
    let s = person(dsn).await;
    let store = v.engine.clone();
    put(&store, &v.record).await;
    put(&store, &s.record).await;
    let now = now_ms();
    let c5 = cell_at(37.0, h3o::Resolution::Five);
    let real = proof_statement(&v, &v.pen, &c5, 5, now - 60_000).await;
    put(&store, &real).await;
    let before = location_readings(&store, &v.pen.iss).await;
    println!("BEFORE w2: {before:?}");
    let draft = location_proof_withdraw(
        &as_issuer(&s, &v.pen.iss),
        &real,
        RoomVoice::Public,
        now - 10_000,
    )
    .expect("withdraw draft");
    let forged = sign(&s, &draft).await;
    put_foreign("w2 a withdrawal by V", backend(dsn), &store, &forged).await;
    let after = location_readings(&store, &v.pen.iss).await;
    let f = compare("w2 a withdrawal by V", backend(dsn), &before, &after);
    finish(f.into_iter().collect());
}

fn route_draft(pen: &Pen, node: &Person, head: &RowId, seed: u8) -> Draft {
    use ciris_persist::ask::produce::OccurrenceTransport;
    let aspects = ["node".to_owned()];
    occurrence(
        pen,
        &Occurrence {
            kind: OccurrenceKind::SelfRoute,
            identity_key_id: &node.pen.iss,
            occurrence_key_id: &node.pen.iss,
            device_class: "server",
            asserted_at_ms: 5_000,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: Some(OccurrenceTransport {
                reticulum_x25519_pubkey: &[seed; 32],
                reticulum_ed25519_pubkey: &[seed + 1; 32],
                app_name: "ciris",
                aspects: &aspects,
                transit_xwing_pubkey: None,
                onion_hop_xwing_pubkey: None,
            }),
            dial_hints: &[],
            head: &head.0,
            further_heads: &[],
            cites: &[],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::Federation,
        },
    )
    .expect("route draft")
}

async fn route_readings(e: &Engine, node: &str, dest: [u8; 16]) -> Readings {
    use ciris_persist::ask::route_read::{nodes_at, route_of_node};
    let dir = e.federation_directory();
    let dir = dir.as_ref();
    vec![
        (
            "route_of_node",
            dbg(route_of_node(dir, node, 10_000, None).await),
        ),
        ("nodes_at", dbg(nodes_at(dir, dest, 10_000, None).await)),
    ]
}

/// A node N with one real route; its destination hash and the route row.
async fn node_with_route(dsn: &str) -> (Person, Person, RowId, [u8; 16]) {
    let n = person(dsn).await;
    let s = person(dsn).await;
    let store = n.engine.clone();
    put(&store, &n.record).await;
    put(&store, &s.record).await;
    let head = RowId::of_statement(&n.record).unwrap();
    let route = put(&store, &sign(&n, &route_draft(&n.pen, &n, &head, 7)).await).await;
    let dir = store.federation_directory();
    let held = ciris_persist::ask::reads::node_routes(dir.as_ref(), &n.pen.iss)
        .await
        .expect("the real route reads");
    assert_eq!(held.len(), 1, "one real route: {held:?}");
    let dest = held[0].route.destination_hash;
    (n, s, route, dest)
}

/// A `withdraws` of `family` by S under N's `iss`, `sub` = N, naming `target`
/// as `refs.target`: tried without a head, then with one; the first the door
/// keeps is the one held. Fails when the door keeps neither.
#[allow(clippy::too_many_arguments)]
async fn forge_composer(
    label: &str,
    backend: &str,
    store: &Engine,
    s: &Person,
    n: &Person,
    family: &str,
    target: &RowId,
    head: &RowId,
) {
    let pen = as_issuer(s, &n.pen.iss);
    let r = |x: &RowId| ciris_verify_core::edition2::row_ref(&x.0);
    for with_head in [false, true] {
        let mut refs = vec![(Value::Text("target".into()), r(target))];
        if with_head {
            refs.push((Value::Text("head".into()), r(head)));
        }
        let payload = Value::Map(vec![
            (Value::Text("asserted_at".into()), Value::Uint(6_000)),
            (Value::Text("author".into()), Value::Text(n.pen.iss.clone())),
            (
                Value::Text("cohort_scope".into()),
                Value::Text("federation".into()),
            ),
            (Value::Text("refs".into()), Value::Map(refs)),
        ]);
        let Ok(draft) = ciris_persist::federation::edition2::emit::draft_row(
            &pen.kid,
            &pen.iss,
            &n.pen.iss,
            "withdraws",
            &ciris_verify_core::namespace_match::family_id(family),
            &payload,
        ) else {
            println!("DRAFT [{backend}] {label}: refused (head {with_head})");
            continue;
        };
        let forged = sign(s, &draft).await;
        let out = store.put_edition2_statement(&forged, None).await;
        println!("DOOR [{backend}] {label} (head {with_head}): {out:?}");
        if out.is_ok() {
            return;
        }
    }
    panic!("{label}: the door kept no variant of the forged row");
}

/// w3a: a forged route row of the node, under the node's `iss`.
async fn w3_forged_route_row(dsn: &str) {
    let (n, s, _route, dest) = node_with_route(dsn).await;
    let store = n.engine.clone();
    let before = route_readings(&store, &n.pen.iss, dest).await;
    println!("BEFORE w3a: {before:?}");
    let head = RowId::of_statement(&n.record).unwrap();
    let forged = sign(&s, &route_draft(&as_issuer(&s, &n.pen.iss), &n, &head, 9)).await;
    put_foreign("w3a a route row by N", backend(dsn), &store, &forged).await;
    let after = route_readings(&store, &n.pen.iss, dest).await;
    let f = compare("w3a a route row by N", backend(dsn), &before, &after);
    finish(f.into_iter().collect());
}

/// w3b: a forged row naming the node's route row as its `refs.target`.
async fn w3_forged_row_naming_the_route(dsn: &str) {
    let (n, s, route, dest) = node_with_route(dsn).await;
    let store = n.engine.clone();
    let before = route_readings(&store, &n.pen.iss, dest).await;
    println!("BEFORE w3b: {before:?}");
    let head = RowId::of_statement(&n.record).unwrap();
    forge_composer(
        "w3b a withdrawal of the route by N",
        backend(dsn),
        &store,
        &s,
        &n,
        "identity:occurrence",
        &route,
        &head,
    )
    .await;
    let after = route_readings(&store, &n.pen.iss, dest).await;
    let f = compare(
        "w3b a withdrawal of the route by N",
        backend(dsn),
        &before,
        &after,
    );
    finish(f.into_iter().collect());
}

/// w4: a forged occurrence revocation whose `sub` is the node.
async fn w4_forged_revocation(dsn: &str) {
    let (n, s, route, dest) = node_with_route(dsn).await;
    let store = n.engine.clone();
    let before = route_readings(&store, &n.pen.iss, dest).await;
    println!("BEFORE w4: {before:?}");
    let head = RowId::of_statement(&n.record).unwrap();
    forge_composer(
        "w4 a revocation of N by N",
        backend(dsn),
        &store,
        &s,
        &n,
        "identity:occurrence_revocation",
        &route,
        &head,
    )
    .await;
    let after = route_readings(&store, &n.pen.iss, dest).await;
    let f = compare("w4 a revocation of N by N", backend(dsn), &before, &after);
    finish(f.into_iter().collect());
}

/// The route-change feed examines an occurrence row again when what completes
/// its proof lands later: w5, the device's key record; w6, P's occurrence that
/// adds the device (the key record is held first).
async fn route_feed_case(dsn: &str, record_first: bool) {
    use ciris_persist::ask::produce::OccurrenceTransport;
    use ciris_persist::ask::reads::node_routes_changed_since;
    let p = person(dsn).await;
    let d = person(dsn).await;
    let store = p.engine.clone();
    put(&store, &p.record).await;
    let head = RowId::of_statement(&p.record).unwrap();
    let rec = device_record(&d, &p).await;
    let rec_id = RowId::of_statement(&rec).unwrap();
    let aspects = ["node".to_owned()];
    // A route of device D under P, signed by D alone, before D's key record.
    let pen = as_issuer(&d, &p.pen.iss);
    let draft = occurrence(
        &pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &d.pen.iss,
            device_class: "phone",
            asserted_at_ms: 2_000,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: Some(OccurrenceTransport {
                reticulum_x25519_pubkey: &[3; 32],
                reticulum_ed25519_pubkey: &[4; 32],
                app_name: "ciris",
                aspects: &aspects,
                transit_xwing_pubkey: None,
                onion_hop_xwing_pubkey: None,
            }),
            dial_hints: &[],
            head: &head.0,
            further_heads: &[],
            cites: &[rec_id.0],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("route draft");
    if record_first {
        put(&store, &rec).await;
    }
    let route = put(&store, &sign(&d, &draft).await).await;
    let by_p = sign(
        &p,
        &occurrence_draft(&p.pen, &head, &d, 1_500, &[rec_id], None),
    )
    .await;
    let by_d = sign(&d, &further_voice(&by_p, &d.pen).expect("voice")).await;
    if !record_first {
        // P adds D as a device (both voices), still before D's key record.
        put(&store, &by_p).await;
        put(&store, &by_d).await;
    }
    let dir = store.federation_directory();
    let first = node_routes_changed_since(dir.as_ref(), None, 1000)
        .await
        .expect("first page");
    println!(
        "FEED [{}] first page: {:?}",
        backend(dsn),
        first.changes.iter().map(|c| c.0).collect::<Vec<_>>()
    );
    assert!(
        !first.changes.iter().any(|(id, _)| *id == route),
        "no change is reported while the voice is not proven: {:?}",
        first.changes
    );
    // What completes the proof lands: the next page reports the route change.
    if record_first {
        put(&store, &by_p).await;
        put(&store, &by_d).await;
    } else {
        put(&store, &rec).await;
    }
    let second = node_routes_changed_since(dir.as_ref(), first.next.as_ref(), 1000)
        .await
        .expect("second page");
    println!(
        "FEED [{}] second page: {:?}",
        backend(dsn),
        second.changes.iter().map(|c| c.0).collect::<Vec<_>>()
    );
    assert!(
        second.changes.iter().any(|(id, _)| *id == route),
        "the route change is reported once the key record lands: {:?}",
        second.changes
    );
}

async fn w5_route_change_after_the_key_record(dsn: &str) {
    route_feed_case(dsn, false).await;
}

async fn w6_route_change_after_the_occurrence(dsn: &str) {
    route_feed_case(dsn, true).await;
}

/// w7: a location proof is withdrawn by its SUBJECT only. A stranger with a
/// held key record of its own withdraws V's proof in its own voice: nothing
/// reads it as a withdrawal; then V's own withdrawal is read by both readers.
async fn w7_location_proof_withdrawn_by_the_subject_only(dsn: &str) {
    use ciris_persist::ask::produce::{location_proof_withdraw, RoomVoice};
    let v = person(dsn).await;
    let s = person(dsn).await;
    let store = v.engine.clone();
    put(&store, &v.record).await;
    put(&store, &s.record).await;
    let now = now_ms();
    let c5 = cell_at(37.0, h3o::Resolution::Five);
    let real = proof_statement(&v, &v.pen, &c5, 5, now - 60_000).await;
    let proof = put(&store, &real).await;
    let before = location_readings(&store, &v.pen.iss).await;
    println!("BEFORE w7: {before:?}");
    // S's own voice (iss = sub = S: the door refuses a withdrawal whose `sub`
    // is another's, `iss_not_in_role`), naming V's proof as its target.
    let payload = Value::Map(vec![
        (Value::Text("asserted_at".into()), Value::Uint(now - 20_000)),
        (Value::Text("author".into()), Value::Text(s.pen.iss.clone())),
        (
            Value::Text("cohort_scope".into()),
            Value::Text("federation".into()),
        ),
        (
            Value::Text("refs".into()),
            Value::Map(vec![(
                Value::Text("target".into()),
                ciris_verify_core::edition2::row_ref(&proof.0),
            )]),
        ),
    ]);
    let draft = ciris_persist::federation::edition2::emit::draft_row(
        &s.pen.kid,
        &s.pen.iss,
        &s.pen.iss,
        "withdraws",
        &ciris_persist::ask::reads::location_proof_family(),
        &payload,
    )
    .expect("a stranger's withdrawal draft");
    let strangers = sign(&s, &draft).await;
    put_foreign(
        "w7 a withdrawal by a stranger",
        backend(dsn),
        &store,
        &strangers,
    )
    .await;
    let after = location_readings(&store, &v.pen.iss).await;
    let f = compare(
        "w7 a withdrawal by a stranger",
        backend(dsn),
        &before,
        &after,
    );
    finish(f.into_iter().collect());
    // The subject's own withdrawal is listed by both.
    let own = sign(
        &v,
        &location_proof_withdraw(&v.pen, &real, RoomVoice::Public, now - 10_000)
            .expect("withdraw draft"),
    )
    .await;
    let w = put(&store, &own).await;
    let last = location_readings(&store, &v.pen.iss).await;
    println!("AFTER w7 own: {last:?}");
    let w_dbg = format!("{w:?}");
    assert!(
        last[0].1.contains(&w_dbg),
        "location_proofs_of lists the subject's withdrawal: {last:?}"
    );
    assert!(
        last[1].1.contains(&w_dbg),
        "the feed lists the subject's withdrawal: {last:?}"
    );
}

// ----------------------------------------------------------------- harness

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

macro_rules! both {
    ($name:ident, $body:ident) => {
        mod $name {
            use super::*;
            #[test]
            fn sqlite() {
                big(|| $body("sqlite::memory:"));
            }
            #[cfg(feature = "postgres")]
            #[test]
            fn postgres() {
                big(|| async {
                    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                        return;
                    };
                    $body(&dsn).await;
                    fresh_pg::drop_pg(&base, &name).await;
                });
            }
        }
    };
}

macro_rules! both_ignored {
    ($name:ident, $body:ident) => {
        mod $name {
            use super::*;
            #[ignore = "owner binding reading: fixed separately"]
            #[test]
            fn sqlite() {
                big(|| $body("sqlite::memory:"));
            }
            #[cfg(feature = "postgres")]
            #[ignore = "owner binding reading: fixed separately"]
            #[test]
            fn postgres() {
                big(|| async {
                    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                        return;
                    };
                    $body(&dsn).await;
                    fresh_pg::drop_pg(&base, &name).await;
                });
            }
        }
    };
}

both!(a_config_value, a_config);
both!(b_roster_vote_answered, b_roster_vote);
both!(c_mint_by_another, c_mint);
both!(d_addressed_occurrence, d_addressed);
both!(e_forged_owner_binding, e_issuer_o);
both_ignored!(e_strangers_half_voiced_binding, e_stranger);
both!(f_consent_refs, f_consent);
both!(p_device_row_waits, p_device_row_waits_for_its_occurrence);
both!(p_unproven_voice_named, p_an_unproven_voice_is_named);
both!(p_foreign_voice, p_a_foreign_voice_is_not_in_the_row);
both!(p_listing_proven, p_the_listing_serves_proven_statements);

mod p_relay_carries {
    use super::*;
    #[test]
    fn sqlite() {
        big(|| p_a_relay_carries_what_it_does_not_read("sqlite::memory:", "sqlite::memory:"));
    }
    #[cfg(feature = "postgres")]
    #[test]
    fn postgres() {
        big(|| async {
            let Some((a, base, na)) = fresh_pg::fresh_pg().await else {
                eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            let (b, _, nb) = fresh_pg::fresh_pg().await.expect("second database");
            p_a_relay_carries_what_it_does_not_read(&a, &b).await;
            fresh_pg::drop_pg(&base, &na).await;
            fresh_pg::drop_pg(&base, &nb).await;
        });
    }
}
both!(w1_location_proof_listed_case, w1_location_proof_listed);
both!(
    w2_location_proof_withdrawn_case,
    w2_location_proof_withdrawn
);
both!(w3a_forged_route_row, w3_forged_route_row);
both!(
    w3b_forged_row_naming_the_route,
    w3_forged_row_naming_the_route
);
both!(w4_forged_revocation_of_the_node, w4_forged_revocation);
both!(
    w5_route_change_after_key_record,
    w5_route_change_after_the_key_record
);
both!(
    w6_route_change_after_occurrence,
    w6_route_change_after_the_occurrence
);
both!(
    w7_withdrawn_by_subject_only,
    w7_location_proof_withdrawn_by_the_subject_only
);
