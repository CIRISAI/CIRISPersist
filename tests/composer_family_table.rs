//! A printer: what each read says of a held row before and after a composer
//! that names it, by the composer's family. One line a case, for a founding
//! record, a replication consent, a device grant, a post, an owner binding, a
//! root acceptance and a room acceptance; then what a `supersedes` reads as
//! while the row it names has not concluded.
//!
//! It asserts nothing about the table and ends each test with a panic that
//! carries it, so that a run prints it. On sqlite, and on postgres when
//! `CIRIS_PERSIST_TEST_PG_URL` is set.
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::accord_root::{live_acceptances, owner_of};
use ciris_persist::ask::claims::{config_value, consent_may_send};
use ciris_persist::ask::in_force::device_grants_to;
use ciris_persist::ask::produce::{
    accept_invitation, accept_root, claim_withdraw, config_set, consent_grant, content_row,
    counted_widening, device_grant, found_room, further_voice, owner_binding, propose_member,
    BindingScope, Change, ClaimScope, ConfigSet, ContentFacts, DeviceGrant, Founder, Founding,
    GroupKind, Pen, Proposal, ReplicationGrant, RoomVoice,
};
use ciris_persist::ask::rows::{decode_statement, load_row, Loaded};
use ciris_persist::ask::seats::{concluded_room, group_id32};
use ciris_persist::ask::withdrawals::withdrawn_held;
use ciris_persist::federation::edition2::emit::{
    draft_row, family_of_dimension, key_record_draft, sorted_map, with_member, Draft,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::federation::edition2::verdict::{row_state, RowState};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::row_ref;
use ciris_verify_core::namespace_match::family_id;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

struct Person {
    name: &'static str,
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

/// A key holder: an engine of its own that only signs.
async fn person(name: &'static str) -> Person {
    let seed = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "composer-family").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("composer-family-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("composer-family".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), "sqlite::memory:")
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        name,
        engine,
        pen: Pen { kid, iss },
        record,
    }
}

async fn sign(p: &Person, d: &Draft) -> Vec<u8> {
    p.engine.sign_draft(d).await.expect("sign draft")
}

async fn voice(p: &Person, st: &[u8]) -> Vec<u8> {
    sign(p, &further_voice(st, &p.pen).expect("voice draft")).await
}

fn row(st: &[u8]) -> RowId {
    RowId::of_statement(st).expect("row id")
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
}

/// The door's answer, its variant's name only.
async fn offer(e: &Engine, st: &[u8]) -> String {
    match e.put_edition2_statement(st, None).await {
        Ok(o) => {
            let s = format!("{o:?}");
            s.split([' ', '(', '{']).next().unwrap_or("").to_owned()
        }
        Err(err) => {
            let s = err.to_string().replace('\n', " ");
            format!("refused: {}", s.chars().take(90).collect::<String>())
        }
    }
}

async fn must_land(e: &Engine, step: &str, st: &[u8]) {
    let o = offer(e, st).await;
    assert!(!o.starts_with("refused"), "{step}: {o}");
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Roster,
    Consent,
    Grant,
    Post,
    Binding,
    RootAcceptance,
    RoomAcceptance,
}

const KINDS: [Kind; 7] = [
    Kind::Roster,
    Kind::Consent,
    Kind::Grant,
    Kind::Post,
    Kind::Binding,
    Kind::RootAcceptance,
    Kind::RoomAcceptance,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum By {
    Author,
    /// The peer, client or node the row is about.
    Subject,
    Another,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    /// A `withdraws` under the target's own family.
    Own,
    /// A `withdraws` under `membership:{stage}`.
    Membership,
    /// A `withdraws` under `self:delegates_to`.
    Delegates,
    /// A `withdraws` under `config:{key}`.
    Config,
    /// A `supersedes` that is a `config:{key}` row.
    Supersedes,
}

/// One held target and what its reads need.
struct Target {
    st: Vec<u8>,
    head: Option<[u8; 32]>,
    at: u64,
    group: String,
}

async fn room(e: &Engine, a: &Person, b: &Person) -> (String, Vec<u8>) {
    let nonce = fresh();
    let founders = [&a.pen.iss, &b.pen.iss].map(|k| Founder {
        key: k.clone(),
        role: None,
    });
    let f = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "room",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 1_000,
            nonce: &nonce,
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let st = sign(a, &f.draft).await;
    must_land(e, "the founding, A", &st).await;
    must_land(e, "the founding, B", &voice(b, &st).await).await;
    (f.group, st)
}

/// The target of one case, landed: B its author (of a roster, a founder).
async fn target(e: &Engine, kind: Kind, a: &Person, b: &Person, c: &Person) -> Target {
    let of = |st: Vec<u8>, at: u64| Target {
        st,
        head: None,
        at,
        group: String::new(),
    };
    match kind {
        Kind::Roster => {
            let (group, st) = room(e, a, b).await;
            Target {
                head: Some(row(&st).0),
                st,
                at: 2_000,
                group,
            }
        }
        Kind::Consent => {
            let d = consent_grant(
                &b.pen,
                &ReplicationGrant {
                    peer: &c.pen.iss,
                    classes: &["trace:"],
                    for_key: None,
                    valid_until_ms: None,
                    scope: ClaimScope::SelfCollective,
                    cites: &[],
                    cohorts: None,
                    asserted_at_ms: 1_000,
                    replaces: None,
                },
            )
            .expect("consent");
            let st = sign(b, &d).await;
            must_land(e, "the consent", &st).await;
            of(st, 2_000)
        }
        Kind::Grant => {
            let at = now_ms() - 60_000;
            let d = device_grant(
                &b.pen,
                &DeviceGrant {
                    delegate: &c.pen.iss,
                    scope: &["act_on_behalf"],
                    purpose: Some("a purpose"),
                    valid_from_ms: None,
                    valid_until_ms: at + 3_600_000,
                    at: BindingScope::SelfScope,
                    head: None,
                    asserted_at_ms: at,
                },
            )
            .expect("grant");
            let st = sign(b, &d).await;
            must_land(e, "the grant", &st).await;
            must_land(e, "the client's voice", &voice(c, &st).await).await;
            of(st, at + 1_000)
        }
        Kind::Post => {
            let (group, roster) = room(e, a, b).await;
            let head = row(&roster).0;
            let body = Value::Map(vec![(Value::Text("a".into()), Value::Uint(1))]);
            let d = content_row(
                &b.pen,
                "chat:message:v1",
                &body,
                &ContentFacts {
                    kind: GroupKind::Community,
                    group: &group,
                    head: &head,
                    prev: None,
                    further_prev: &[],
                    answers: None,
                    voice: RoomVoice::Public,
                    asserted_at_ms: 2_000,
                },
            )
            .expect("post")
            .draft;
            let st = sign(b, &d).await;
            must_land(e, "the post", &st).await;
            Target {
                st,
                head: Some(head),
                at: 3_000,
                group,
            }
        }
        Kind::Binding => {
            let d = owner_binding(
                &b.pen,
                &c.pen.iss,
                &["infra:serve".to_owned()],
                &BindingScope::Federation,
                1_000,
            )
            .expect("binding");
            let st = sign(b, &d).await;
            must_land(e, "the binding", &st).await;
            must_land(e, "the node's voice", &voice(c, &st).await).await;
            of(st, 2_000)
        }
        Kind::RootAcceptance => {
            let d = accept_root(
                &b.pen,
                "root-family-key",
                Some(&row(&b.record).0),
                &[],
                1_000,
                &BindingScope::SelfScope,
            )
            .expect("acceptance");
            let st = sign(b, &d).await;
            must_land(e, "the root acceptance", &st).await;
            of(st, 2_000)
        }
        Kind::RoomAcceptance => {
            // B accepts an invitation to a room of A and C, and is seated.
            let (group, roster) = room(e, a, c).await;
            let head = row(&roster).0;
            let prop = propose_member(
                &a.pen,
                &b.pen.iss,
                &Proposal {
                    kind: GroupKind::Community,
                    group: &group,
                    head: &head,
                    role: None,
                    asserted_at_ms: 2_000,
                    expires_at_ms: 9_000_000_000_000,
                    voice: RoomVoice::Public,
                },
            )
            .expect("proposal");
            let prop = sign(a, &prop).await;
            must_land(e, "the proposal", &prop).await;
            let acc = accept_invitation(
                &b.pen,
                GroupKind::Community,
                &group,
                &row(&prop).0,
                None,
                &RoomVoice::Public,
                2_010,
            )
            .expect("acceptance");
            let st = sign(b, &acc).await;
            must_land(e, "the room acceptance", &st).await;
            let wid = counted_widening(
                &a.pen,
                &Change {
                    kind: GroupKind::Community,
                    group: &group,
                    member: &b.pen.iss,
                    head: &head,
                    effective_at_ms: 2_020,
                    asserted_at_ms: 2_020,
                    voice: RoomVoice::Public,
                },
                &row(&st).0,
                None,
                2_020,
            )
            .expect("widening");
            let wid = sign(a, &wid).await;
            must_land(e, "the widening, A", &wid).await;
            must_land(e, "the widening, C", &voice(c, &wid).await).await;
            Target {
                st,
                head: Some(head),
                at: 3_000,
                group,
            }
        }
    }
}

/// A composer by `p` naming `t`.
async fn composer(p: &Person, t: &Target, form: Form) -> Draft {
    let rec = decode_statement(&t.st).expect("decodes");
    let family = match form {
        Form::Own => rec.family.clone(),
        Form::Membership => family_of_dimension("membership:resignation:v1").expect("a family"),
        Form::Delegates => family_id("self:delegates_to"),
        Form::Config | Form::Supersedes => family_of_dimension("config:x:v1").expect("a family"),
    };
    if form == Form::Supersedes {
        let d = config_set(
            &p.pen,
            &ConfigSet {
                node: &p.pen.iss,
                key: "x",
                value: &Value::Map(vec![(Value::Text("v".into()), Value::Uint(1))]),
                scope: ClaimScope::SelfCollective,
                head: None,
                replaces: None,
                asserted_at_ms: t.at,
            },
        )
        .expect("config row");
        return replacing(&p.pen, &d, &p.pen.iss, &family, &row(&t.st));
    }
    let d = claim_withdraw(&p.pen, &t.st, t.head.as_ref(), t.at).expect("withdraws draft");
    let payload = cde::decode(&d.payload).expect("payload");
    draft_row(
        &p.pen.kid,
        &p.pen.iss,
        &rec.sub,
        "withdraws",
        &family,
        &payload,
    )
    .expect("withdraws row")
}

/// `d` as a `supersedes` of `target`.
fn replacing(pen: &Pen, d: &Draft, sub: &str, family: &str, target: &RowId) -> Draft {
    let refs = sorted_map(vec![(Value::Text("target".into()), row_ref(&target.0))]);
    let payload =
        with_member(cde::decode(&d.payload).expect("payload"), "refs", refs).expect("refs");
    draft_row(&pen.kid, &pen.iss, sub, "supersedes", family, &payload).expect("supersedes row")
}

/// The read a host asks about the target.
async fn host_read(e: &Engine, kind: Kind, t: &Target, people: [&Person; 3]) -> String {
    let dir = e.federation_directory();
    let dir = dir.as_ref();
    let [_, b, c] = people;
    let id = row(&t.st);
    let name = |k: &String| {
        people
            .iter()
            .find(|p| p.pen.iss == *k)
            .map_or("?", |p| p.name)
    };
    let yes = |v: bool| if v { "in force" } else { "ended" }.to_owned();
    match kind {
        Kind::Roster | Kind::RoomAcceptance => {
            let gid = group_id32(&t.group).expect("group id");
            match concluded_room(dir, &gid).await {
                Ok(r) => {
                    let mut m: Vec<&str> = r.roster().iter().map(name).collect();
                    m.sort_unstable();
                    format!("members {}", m.join("+"))
                }
                Err(err) => format!("{err:?}").chars().take(60).collect(),
            }
        }
        Kind::Consent => consent_may_send(
            dir,
            &b.pen.iss,
            &c.pen.iss,
            "trace:x:v1",
            None,
            Some(10_000),
        )
        .await
        .map_or_else(
            |x| format!("{x:?}").chars().take(60).collect(),
            |v| yes(v.grants.contains(&id)),
        ),
        Kind::Grant => device_grants_to(dir, &c.pen.iss, now_ms())
            .await
            .map_or_else(
                |x| format!("{x:?}").chars().take(60).collect(),
                |v| yes(v.iter().any(|g| g.row == id)),
            ),
        // Its one read is the withdrawal read of the next column.
        Kind::Post => "-".to_owned(),
        Kind::Binding => owner_of(dir, &c.pen.iss).await.map_or_else(
            |x| format!("{x:?}").chars().take(60).collect(),
            |r| format!("owner {}", r.owner.as_ref().map_or("none", name)),
        ),
        Kind::RootAcceptance => live_acceptances(dir, &b.pen.iss).await.map_or_else(
            |x| format!("{x:?}").chars().take(60).collect(),
            |v| yes(v.iter().any(|a| a.row_id == id)),
        ),
    }
}

async fn withdrawn(e: &Engine, id: &RowId) -> String {
    let dir = e.federation_directory();
    let Ok(Loaded::Row(p)) = load_row(dir.as_ref(), id).await else {
        return "not presented".to_owned();
    };
    match withdrawn_held(dir.as_ref(), &p).await {
        Ok(Ok(None)) => "stands",
        Ok(Ok(Some(_))) => "withdrawn",
        Ok(Err(_)) => "waits",
        Err(_) => "error",
    }
    .to_owned()
}

fn short(s: &RowState) -> String {
    match s {
        RowState::Held(h) => format!("Held({})", h.reason),
        other => format!("{other:?}"),
    }
}

/// A grant and its replacement in the grant's own family, the grant not yet
/// voiced by its client (so in force to nobody) or not held at all.
async fn replacements(e: &Engine, out: &mut Vec<String>) {
    for held in [true, false] {
        let (b, c) = (person("B").await, person("C").await);
        for p in [&b, &c] {
            must_land(e, "a key record", &p.record).await;
        }
        let at = now_ms() - 60_000;
        let grant = |from: u64| {
            device_grant(
                &b.pen,
                &DeviceGrant {
                    delegate: &c.pen.iss,
                    scope: &["act_on_behalf"],
                    purpose: Some("a purpose"),
                    valid_from_ms: None,
                    valid_until_ms: from + 3_600_000,
                    at: BindingScope::SelfScope,
                    head: None,
                    asserted_at_ms: from,
                },
            )
            .expect("grant")
        };
        let first = sign(&b, &grant(at)).await;
        let d = replacing(
            &b.pen,
            &grant(at + 1_000),
            &c.pen.iss,
            &family_id("self:delegates_to"),
            &row(&first),
        );
        let second = sign(&b, &d).await;
        if held {
            must_land(e, "the first grant, unvoiced", &first).await;
        }
        let door = offer(e, &second).await;
        let by_client = offer(e, &voice(&c, &second).await).await;
        let dir = e.federation_directory();
        let mut s = Vec::new();
        for st in [&first, &second] {
            s.push(
                row_state(dir.as_ref(), &row(st))
                    .await
                    .map_or_else(|x| x.to_string(), |r| short(&r)),
            );
        }
        let live = device_grants_to(dir.as_ref(), &c.pen.iss, now_ms())
            .await
            .map_or_else(
                |x| format!("{x:?}").chars().take(60).collect::<String>(),
                |v| v.iter().any(|g| g.row == row(&second)).to_string(),
            );
        out.push(format!(
            "supersedes | target held {held} | door {door}, {by_client} | target {} | replacement {} | replacement in force {live}",
            s[0], s[1]
        ));
    }
}

/// Whose statement the row is presented as signed by.
async fn presented_signer(e: &Engine, id: &RowId, people: &[&Person]) -> &'static str {
    let dir = e.federation_directory();
    let Ok(Loaded::Row(p)) = load_row(dir.as_ref(), id).await else {
        return "none";
    };
    let iss = p.voices.first().map(|v| v.iss.clone()).unwrap_or_default();
    people
        .iter()
        .find(|x| x.pen.iss == iss)
        .map_or("?", |x| x.name)
}

/// A `supersedes` (a config row) naming a counted widening that one of the
/// room's two members voiced: held, and not concluded.
async fn of_an_unconcluded_row(e: &Engine, a: &Person, out: &mut Vec<String>) {
    let (b, c) = (person("B").await, person("C").await);
    for p in [&b, &c] {
        must_land(e, "a key record", &p.record).await;
    }
    let (group, roster) = room(e, a, &c).await;
    let head = row(&roster).0;
    let prop = propose_member(
        &a.pen,
        &b.pen.iss,
        &Proposal {
            kind: GroupKind::Community,
            group: &group,
            head: &head,
            role: None,
            asserted_at_ms: 2_000,
            expires_at_ms: 9_000_000_000_000,
            voice: RoomVoice::Public,
        },
    )
    .expect("proposal");
    let prop = sign(a, &prop).await;
    must_land(e, "the proposal", &prop).await;
    let acc = accept_invitation(
        &b.pen,
        GroupKind::Community,
        &group,
        &row(&prop).0,
        None,
        &RoomVoice::Public,
        2_010,
    )
    .expect("acceptance");
    let acc = sign(&b, &acc).await;
    must_land(e, "the acceptance", &acc).await;
    let wid = counted_widening(
        &a.pen,
        &Change {
            kind: GroupKind::Community,
            group: &group,
            member: &b.pen.iss,
            head: &head,
            effective_at_ms: 2_020,
            asserted_at_ms: 2_020,
            voice: RoomVoice::Public,
        },
        &row(&acc).0,
        None,
        2_020,
    )
    .expect("widening");
    let wid = sign(a, &wid).await;
    must_land(e, "the widening, A only", &wid).await;
    let t = Target {
        st: wid.clone(),
        head: None,
        at: 3_000,
        group,
    };
    let st = sign(&b, &composer(&b, &t, Form::Supersedes).await).await;
    let door = offer(e, &st).await;
    let dir = e.federation_directory();
    let mut s = Vec::new();
    for x in [&wid, &st] {
        s.push(
            row_state(dir.as_ref(), &row(x))
                .await
                .map_or_else(|x| x.to_string(), |r| short(&r)),
        );
    }
    let slot: String = format!("{:?}", config_value(dir.as_ref(), &b.pen.iss, "x").await)
        .chars()
        .take(80)
        .collect();
    out.push(format!(
        "supersedes | a widening one of two voiced | door {door} | target {} | replacement {} | its value {slot}",
        s[0], s[1]
    ));
}

async fn table(dsn: &str) {
    let seed = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "composer-store").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("composer-store-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("composer-store".into()),
    ));
    let store = Engine::with_signer_pre_genesis(signer, dsn)
        .await
        .expect("store engine");
    let e = &store;
    let (a, other) = (person("A").await, person("D").await);
    for p in [&a, &other] {
        must_land(e, "a key record", &p.record).await;
    }
    let mut out = vec![
        "target | composer by | form | door | read before -> after | withdrawal read".to_owned(),
    ];
    for kind in KINDS {
        for (by, form) in [
            (By::Author, Form::Own),
            (By::Author, Form::Membership),
            (By::Author, Form::Delegates),
            (By::Author, Form::Config),
            (By::Author, Form::Supersedes),
            (By::Subject, Form::Own),
            (By::Subject, Form::Membership),
            (By::Subject, Form::Config),
            (By::Another, Form::Own),
            (By::Another, Form::Membership),
        ] {
            if by == By::Subject && !matches!(kind, Kind::Consent | Kind::Grant | Kind::Binding) {
                continue;
            }
            let (b, c) = (person("B").await, person("C").await);
            for p in [&b, &c] {
                must_land(e, "a key record", &p.record).await;
            }
            let t = target(e, kind, &a, &b, &c).await;
            let before = host_read(e, kind, &t, [&a, &b, &c]).await;
            let signer = presented_signer(e, &row(&t.st), &[&a, &b, &c]).await;
            let p = match by {
                By::Author => &b,
                By::Subject => &c,
                By::Another => &other,
            };
            let st = sign(p, &composer(p, &t, form).await).await;
            let door = offer(e, &st).await;
            let after = host_read(e, kind, &t, [&a, &b, &c]).await;
            let w = withdrawn(e, &row(&t.st)).await;
            out.push(format!(
                "{kind:?}, signer {signer} | {by:?} | {form:?} | {door} | {before} -> {after} | {w}"
            ));
        }
    }
    replacements(e, &mut out).await;
    of_an_unconcluded_row(e, &a, &mut out).await;
    panic!("the table\n{}", out.join("\n"));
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
                .worker_threads(2)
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

#[test]
fn sqlite_table() {
    big(|| async { table("sqlite::memory:").await });
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_table() {
    big(|| async {
        let Some((dsn, _, _)) = fresh_pg::fresh_pg().await else {
            eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        table(&dsn).await;
    });
}
