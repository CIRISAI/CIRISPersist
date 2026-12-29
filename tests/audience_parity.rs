//! v62.7.0 (CIRISPersist#1330) — **the audience and the seat answer what they
//! answered before the indexed reads**, end to end.
//!
//! The per-selector oracle (`tests/scan_index.rs`) says each lookup equals the
//! whole scan's; it cannot say that what is BUILT on the lookups (the owner
//! reading, `person_keys`, the audience, the seat's `person_rows`) still
//! answers as it did. Server measured the seat serving 4.6x fewer rows and
//! withholding more over the same churn on 62.7.0; this witness is the guard.
//!
//! One multi-person store: persons, a later device, contacts (owner bindings
//! addressed to one contact), nodes, rooms with content rows, a revoked key.
//! Three measurements of it, between two rounds of churn (rows added after a
//! first read, keys revoked), each taken over the SAME two directories so the
//! heads and rows cached for a generation are used for the next:
//!
//! - **A**, the real indexed directory;
//! - **B** (`--cfg parity_b`, the 62.7.0 tree only), the same store behind a
//!   wrapper that keeps no generation, so every lookup is a whole scan's.
//!
//! Each measurement is, for every (row, peer): the audience answer; for every
//! (identity, peer): the rows `person_rows` serves, and the candidates it put
//! to the audience (so what it withheld); and the seat reads of every person.
//! A and B must be equal key by key. The answers of A are also written to the
//! file `PARITY_OUT` names, so that the same test built on the 62.6.1 tag (no
//! indexed reads) writes the answers the old code gave, and the two files are
//! compared in CI.
//!
//! Both backends. One test: the counters are the process's.
#![cfg(all(feature = "sqlite", feature = "test-anchor"))]
#![allow(unexpected_cfgs)]

#[path = "common/big_stack.rs"]
mod big_stack;
#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::audience::{may_receive_in, AudienceContext, MayReceive};
use ciris_persist::ask::person::person_rows;
use ciris_persist::ask::produce::{
    content_row, found_room, further_voice, key_record, occurrence, owner_binding_for, revoke_key,
    Addressed, BindingScope, ContentFacts, Founder, Founding, GrantPlacement, GroupKind, KeyRecord,
    KeyRevocation, Occurrence, OccurrenceKind, Pen, RoomVoice,
};
use ciris_persist::ask::seats::{devices_of, person_keys, person_of_key};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::federation::FederationDirectory;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;
use sha2::Digest as _;
use std::collections::BTreeMap;
use std::sync::Arc;

struct Person {
    label: String,
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
    key: ciris_crypto::composite::CompositePublicKey,
}

async fn person(label: &str, seed: u8, ty: &str, dsn: &str) -> Person {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "aud-parity").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("aud-parity-{seed}"),
        Some(Arc::new(mldsa)),
        Some("aud-parity".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &[ty], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        label: label.to_owned(),
        engine,
        pen: Pen { kid, iss },
        record,
        key,
    }
}

/// The store and what is known of it by name.
struct World {
    store: Engine,
    /// Row label to row id.
    rows: BTreeMap<String, RowId>,
    /// Identity reference to label.
    keys: BTreeMap<String, String>,
    /// Counter for distinct instants.
    at: u64,
}

impl World {
    async fn put(&mut self, label: &str, st: &[u8]) -> RowId {
        self.store
            .put_edition2_statement(st, None)
            .await
            .expect("kept");
        let id = RowId::of_statement(st).expect("row id");
        self.rows.entry(label.to_owned()).or_insert(id);
        id
    }

    fn know(&mut self, p: &Person) {
        self.keys.insert(p.pen.iss.clone(), p.label.clone());
    }

    fn next(&mut self) -> u64 {
        self.at += 1;
        self.at
    }

    async fn record(&mut self, p: &Person) {
        self.know(p);
        let l = format!("record:{}", p.label);
        self.put(&l, &p.record).await;
    }

    /// `owner` binds `node` at `scope` (the node voices it too).
    async fn bind(
        &mut self,
        label: &str,
        owner: &Person,
        node: &Person,
        scope: &BindingScope<'_>,
        to: Option<&Addressed<'_>>,
    ) -> RowId {
        let at = 500 + self.next();
        let bd = owner_binding_for(
            &owner.pen,
            &node.pen.iss,
            &["infra:serve".to_owned()],
            scope,
            to,
            at,
        )
        .expect("binding");
        let o = owner.engine.sign_draft(&bd).await.expect("sign");
        let n = node
            .engine
            .sign_draft(&further_voice(&o, &node.pen).expect("voice"))
            .await
            .expect("sign");
        let id = self.put(label, &o).await;
        self.put(&format!("{label}:voice"), &n).await;
        id
    }

    /// The person `a` adds device `d` (its record issued by the person).
    async fn add_device(&mut self, a: &Person, d: &Person) {
        self.know(d);
        let rec = key_record(&KeyRecord {
            key: &d.key,
            identity_types: &["user"],
            asserted_at_ms: 1_000,
            valid_until_ms: None,
            evidence: None,
            room: None,
            issuer: Some(&a.pen.iss),
        })
        .expect("device record draft");
        let st = d.engine.sign_draft(&rec).await.expect("device signs");
        self.put(&format!("record:{}", d.label), &st).await;
        let head = RowId::of_statement(&a.record).unwrap();
        let at = 2_000 + self.next();
        let occ = occurrence(
            &a.pen,
            &Occurrence {
                kind: OccurrenceKind::DeviceUnderPerson {
                    bound_key_types: &["user"],
                },
                identity_key_id: &a.pen.iss,
                occurrence_key_id: &d.pen.iss,
                device_class: "phone",
                asserted_at_ms: at,
                valid_until_ms: None,
                hardware_attestation: None,
                encryption_pubkeys: None,
                transport: None,
                dial_hints: &[],
                head: &head.0,
                further_heads: &[],
                cites: &[],
                room_binding_xwing_pubkey: None,
                for_key_id: None,
                at: BindingScope::SelfScope,
            },
        )
        .expect("device add");
        let by_a = a.engine.sign_draft(&occ).await.expect("person signs");
        let by_d = d
            .engine
            .sign_draft(&further_voice(&by_a, &d.pen).unwrap())
            .await
            .expect("device signs");
        self.put(&format!("add:{}", d.label), &by_a).await;
        self.put(&format!("add:{}:voice", d.label), &by_d).await;
    }

    /// A room founded by `founders` (the first signs first), and one content
    /// row of the first founder in it.
    async fn room(&mut self, name: &str, founders: &[&Person]) {
        let fs: Vec<Founder> = founders
            .iter()
            .map(|x| Founder {
                key: x.pen.iss.clone(),
                role: None,
            })
            .collect();
        let nonce: [u8; 32] = sha2::Sha256::digest(name.as_bytes()).into();
        let first = founders[0];
        let at = 3_000 + self.next();
        let founded = found_room(
            &first.pen,
            &Founding {
                kind: GroupKind::Community,
                name,
                founders: &fs,
                duty_holders: &[],
                consensus_protocol: "majority",
                founded_at_ms: at,
                nonce: &nonce,
                membership: None,
                cites: &[],
                voice: None,
            },
        )
        .expect("found_room");
        let f0 = first
            .engine
            .sign_draft(&founded.draft)
            .await
            .expect("founder signs");
        self.put(&format!("room:{name}"), &f0).await;
        for (i, x) in founders.iter().enumerate().skip(1) {
            let v = x
                .engine
                .sign_draft(&further_voice(&f0, &x.pen).expect("voice"))
                .await
                .expect("founder voice");
            self.put(&format!("room:{name}:voice{i}"), &v).await;
        }
        let head = RowId::of_statement(&f0).unwrap().0;
        self.say(name, first, &founded.group, &head).await;
    }

    /// One more content row by `p` in the room.
    async fn say(&mut self, name: &str, p: &Person, group: &str, head: &[u8; 32]) {
        let n = self.next();
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group,
            head,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: 4_000 + n,
        };
        let msg = p
            .engine
            .sign_draft(
                &content_row(
                    &p.pen,
                    "chat:message:v1",
                    &Value::Map(vec![(Value::Text("n".into()), Value::Uint(n))]),
                    &facts,
                )
                .expect("content row")
                .draft,
            )
            .await
            .expect("signs the message");
        self.put(&format!("say:{name}:{n}"), &msg).await;
    }
}

/// The audience's answer, as one word.
fn word(m: &MayReceive) -> String {
    match m {
        MayReceive::Yes => "Yes".into(),
        MayReceive::No => "No".into(),
        MayReceive::Undecided { why } => format!("Undecided:{why}"),
        MayReceive::Waiting { lacks } => format!("Waiting:{}", lacks.len()),
    }
}

/// An error, as its variant name.
fn kind(e: &impl std::fmt::Debug) -> String {
    format!("{e:?}")
        .split([' ', '(', '{'])
        .next()
        .unwrap_or("")
        .to_owned()
}

/// Every answer the witness compares, by key.
async fn measure<D>(dir: &D, w: &World, peers: &[(&str, String)]) -> BTreeMap<String, String>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = BTreeMap::new();
    let by_row: BTreeMap<RowId, &str> = w.rows.iter().map(|(l, r)| (*r, l.as_str())).collect();
    let name = |k: &str| w.keys.get(k).cloned().unwrap_or_else(|| format!("?{k}"));
    // The audience, per (row, peer).
    let ctx = AudienceContext::load(dir).await.expect("context");
    for (label, row) in &w.rows {
        for (pl, peer) in peers {
            let m = match may_receive_in(dir, &ctx, row, peer).await {
                Ok(m) => word(&m),
                Err(e) => format!("Err:{}", kind(&e)),
            };
            out.insert(format!("may/{label}/{pl}"), m);
        }
    }
    // The seat's served rows and what it put to the audience, per
    // (identity, peer).
    for (il, identity) in peers {
        for (pl, peer) in peers {
            let mut served: Vec<String> = Vec::new();
            let mut candidates = 0u32;
            let mut cursor: Option<RowId> = None;
            let res = loop {
                match person_rows(dir, identity, peer, 256, cursor.as_ref()).await {
                    Ok(page) => {
                        candidates += page.work.candidates;
                        served.extend(page.rows.iter().map(|r| {
                            by_row
                                .get(&r.row)
                                .map_or_else(|| "?".to_owned(), |l| (*l).to_owned())
                        }));
                        match page.next {
                            Some(n) => cursor = Some(n),
                            None => break Ok(()),
                        }
                    }
                    Err(e) => break Err(kind(&e)),
                }
            };
            served.sort();
            let v = match res {
                Ok(()) => format!(
                    "served={} candidates={candidates} withheld={}",
                    served.join(","),
                    (candidates as usize).saturating_sub(served.len())
                ),
                Err(e) => format!("Err:{e}"),
            };
            out.insert(format!("rows/{il}/{pl}"), v);
        }
    }
    // The seat reads of each person.
    for (pl, key) in peers {
        let keys = match person_keys(dir, key).await {
            Ok(ks) => ks.iter().map(|k| name(k)).collect::<Vec<_>>().join(","),
            Err(e) => format!("Err:{}", kind(&e)),
        };
        out.insert(format!("person_keys/{pl}"), keys);
        let of = match person_of_key(dir, key, ciris_persist::ask::seats::Reader::Everyone).await {
            Ok(p) => p.map_or_else(|| "none".to_owned(), |p| name(&p)),
            Err(e) => format!("Err:{}", kind(&e)),
        };
        out.insert(format!("person_of_key/{pl}"), of);
        let devs =
            match devices_of(dir, key, true, ciris_persist::ask::seats::Reader::Everyone).await {
                Ok(ds) => {
                    let mut v: Vec<String> = ds
                        .iter()
                        .map(|d| format!("{}:{}", name(&d.key), d.live))
                        .collect();
                    v.sort();
                    v.join(",")
                }
                Err(e) => format!("Err:{}", kind(&e)),
            };
        out.insert(format!("devices_of/{pl}"), devs);
    }
    out
}

/// The differences of two measurements, by key.
#[cfg(parity_b)]
fn differences(
    a: &BTreeMap<String, String>,
    b: &BTreeMap<String, String>,
) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for (k, va) in a {
        let vb = b.get(k).cloned().unwrap_or_else(|| "<absent>".into());
        if *va != vb {
            out.push((k.clone(), va.clone(), vb));
        }
    }
    out
}

fn peers_of(all: &[&Person]) -> Vec<(&'static str, String)> {
    // The labels are leaked once: a test's names, kept for its life.
    all.iter()
        .map(|p| {
            let l: &'static str = Box::leak(p.label.clone().into_boxed_str());
            (l, p.pen.iss.clone())
        })
        .collect()
}

type Rounds = Vec<(String, BTreeMap<String, String>)>;

/// One backend: build, measure, churn, measure, churn, measure.
async fn run(dsn: &str, signers: &str) -> Rounds {
    let p1 = person("P1", 0xA1, "user", dsn).await;
    let p2 = person("P2", 0xA2, "user", signers).await;
    let p3 = person("P3", 0xA3, "user", signers).await;
    let st = person("S", 0xA4, "user", signers).await;
    let n1 = person("N1", 0xB1, "node", signers).await;
    let n2 = person("N2", 0xB2, "node", signers).await;
    let n3 = person("N3", 0xB3, "node", signers).await;
    let d1 = person("D1", 0xC1, "user", signers).await;
    let d1b = person("D1b", 0xC2, "user", signers).await;
    let d2 = person("D2", 0xC3, "user", signers).await;
    let mut w = World {
        store: p1.engine.clone(),
        rows: BTreeMap::new(),
        keys: BTreeMap::new(),
        at: 0,
    };
    for x in [&p1, &p2, &p3, &st, &n1, &n2, &n3] {
        w.record(x).await;
    }
    // Round 0: P1 owns N1 and N3, P2 owns N2; rows at self; P1's N1 is
    // addressed to the contact P2; one device each for P1 and P2; a room of P1
    // and P2 with a row in it.
    w.bind("bind:N1:fed", &p1, &n1, &BindingScope::Federation, None)
        .await;
    w.bind("bind:N3:fed", &p1, &n3, &BindingScope::Federation, None)
        .await;
    w.bind("bind:N2:fed", &p2, &n2, &BindingScope::Federation, None)
        .await;
    for i in 0..6 {
        w.bind(
            &format!("self:N1:{i}"),
            &p1,
            &n1,
            &BindingScope::SelfScope,
            None,
        )
        .await;
    }
    w.bind(
        "to:N1:P2",
        &p1,
        &n1,
        &BindingScope::SelfScope,
        Some(&Addressed {
            contact: &p2.pen.iss,
            contact_code: None,
        }),
    )
    .await;
    for i in 0..3 {
        w.bind(
            &format!("self:N2:{i}"),
            &p2,
            &n2,
            &BindingScope::SelfScope,
            None,
        )
        .await;
    }
    w.add_device(&p1, &d1).await;
    w.add_device(&p2, &d2).await;
    w.room("R1", &[&p1, &p2]).await;

    let everyone = [&p1, &p2, &p3, &st, &n1, &n2, &n3, &d1, &d1b, &d2];
    let peers = peers_of(&everyone);
    let dir_a = w.store.federation_directory();
    #[cfg(parity_b)]
    let dir_b =
        ciris_persist::federation::directory_double::FaultInjectingDirectory::new(dir_a.clone())
            .without_generation();

    let mut rounds: Rounds = Vec::new();
    macro_rules! take {
        ($tag:expr) => {{
            let a = measure(dir_a.as_ref(), &w, &peers).await;
            #[cfg(parity_b)]
            {
                let b = measure(&dir_b, &w, &peers).await;
                let diff = differences(&a, &b);
                for (k, va, vb) in diff.iter().take(60) {
                    eprintln!(
                        "PARITY MISMATCH [{}] {k}: indexed = {va} | scan = {vb}",
                        $tag
                    );
                }
                assert!(
                    diff.is_empty(),
                    "[{}] {} answers differ between the indexed directory and the scan",
                    $tag,
                    diff.len()
                );
            }
            eprintln!("PARITY [{}]: {} answers", $tag, a.len());
            rounds.push(($tag.to_owned(), a));
        }};
    }
    take!("0:built");
    // A second read over the same generation: the cached heads and rows.
    take!("0:again");

    // Churn 1: rows added after a first read.
    w.add_device(&p1, &d1b).await;
    for i in 0..10 {
        w.bind(
            &format!("self:N1:late{i}"),
            &p1,
            &n1,
            &BindingScope::SelfScope,
            None,
        )
        .await;
    }
    w.bind(
        "to:N3:P3",
        &p1,
        &n3,
        &BindingScope::SelfScope,
        Some(&Addressed {
            contact: &p3.pen.iss,
            contact_code: None,
        }),
    )
    .await;
    w.room("R2", &[&p1, &p3]).await;
    take!("1:churned");

    // Churn 2: keys revoked. D1 by P1 (a claim), N3 by itself (retired).
    let r1 = revoke_key(
        &p1.pen,
        &KeyRevocation {
            revoked_key: &d1.pen.iss,
            revoked_after_ms: Some(2_500),
            placement: GrantPlacement::Federation,
            cites: &[],
            trusted_through: &[],
            asserted_at_ms: 5_000,
        },
    )
    .expect("revocation");
    let st1 = p1.engine.sign_draft(&r1).await.expect("signs");
    w.put("revoke:D1", &st1).await;
    let r3 = revoke_key(
        &n3.pen,
        &KeyRevocation {
            revoked_key: &n3.pen.iss,
            revoked_after_ms: None,
            placement: GrantPlacement::Federation,
            cites: &[],
            trusted_through: &[],
            asserted_at_ms: 5_001,
        },
    )
    .expect("revocation");
    let st3 = n3.engine.sign_draft(&r3).await.expect("signs");
    w.put("revoke:N3", &st3).await;
    w.bind("self:N1:after", &p1, &n1, &BindingScope::SelfScope, None)
        .await;
    take!("2:revoked");
    take!("2:again");
    rounds
}

fn write(out: &BTreeMap<String, Rounds>) {
    let Ok(path) = std::env::var("PARITY_OUT") else {
        return;
    };
    let v: serde_json::Value = out
        .iter()
        .map(|(backend, rounds)| {
            let r: serde_json::Map<String, serde_json::Value> = rounds
                .iter()
                .map(|(tag, m)| {
                    let m: serde_json::Map<String, serde_json::Value> = m
                        .iter()
                        .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
                        .collect();
                    (tag.clone(), serde_json::Value::Object(m))
                })
                .collect();
            (backend.clone(), serde_json::Value::Object(r))
        })
        .collect::<serde_json::Map<_, _>>()
        .into();
    std::fs::write(path, serde_json::to_string_pretty(&v).expect("json")).expect("write");
}

#[test]
fn the_audience_and_the_seat_answer_as_the_scan_does() {
    big_stack::big(both_databases);
}

async fn both_databases() {
    let mut out: BTreeMap<String, Rounds> = BTreeMap::new();
    out.insert(
        "sqlite".to_owned(),
        run("sqlite::memory:", "sqlite::memory:").await,
    );
    #[cfg(feature = "postgres")]
    match fresh_pg::fresh_pg().await {
        Some((dsn, base, name)) => {
            out.insert("postgres".to_owned(), run(&dsn, &dsn).await);
            fresh_pg::drop_pg(&base, &name).await;
        }
        None => eprintln!("postgres skipped: CIRIS_PERSIST_TEST_PG_URL unset"),
    }
    // Something is served, and something is withheld: a witness over rows
    // nobody may receive proves nothing.
    for (backend, rounds) in &out {
        let (_, last) = rounds.last().expect("a round");
        let yes = last
            .iter()
            .filter(|(k, v)| k.starts_with("may/") && *v == "Yes")
            .count();
        let no = last
            .iter()
            .filter(|(k, v)| k.starts_with("may/") && *v == "No")
            .count();
        eprintln!("PARITY {backend}: {yes} Yes, {no} No in the last round");
        assert!(yes > 0 && no > 0, "{backend}: a store with both answers");
    }
    write(&out);
}
