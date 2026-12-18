//! What a contact, and a household member, read of a person's devices when
//! the rows the person's occurrence planner makes (`plan_occurrences`,
//! `plan_evictions`) are delivered to them as `may_receive` allows.
//!
//! Person P has device D1 (its first key) and a second device D2 landed at
//! `self`. P owns three nodes: N bound to contact C (addressed), N2 bound to
//! contact C2 (addressed), N3 bound at a household (`family`) that P and the
//! member M founded. The planner is asked for the rows each binding owes, the
//! rows are signed and put into P's store S, and each reader is handed the
//! rows `may_receive` answers `Yes` for. C2 is handed, besides, the `self`
//! rows behind the device rows' heads, put through the door in order.
//!
//! Printed, for every reader and at both moments (D2 landed, D2 removed at
//! `self` and the planner asked again): what the door answered for every row,
//! `devices_of`, `person_of_key`, and the rows a waiting answer names.
//! Asserted: C2 reads D1, D2 and D3, then D1 and D3, and D2 is no longer P's. C and M
//! are printed, with a note when an answer is clean of any sign of a gap.
//!
//! Both backends: postgres runs on databases of its own when
//! `CIRIS_PERSIST_TEST_PG_URL` is set.
#![cfg(feature = "sqlite")]
#![allow(clippy::too_many_lines, clippy::too_many_arguments)]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::audience::{may_receive, MayReceive};
use ciris_persist::ask::moderation::{roster_vote, VoteState};
use ciris_persist::ask::occurrence_plan::{
    plan_evictions, plan_occurrences, OwedScope, PlannedDraft,
};
use ciris_persist::ask::produce::{
    found_room, further_voice, key_record, occurrence, owner_binding_for, Addressed, BindingScope,
    Eviction, Founder, Founding, GrantPlacement, GroupKind, KeyRecord, Occurrence, OccurrenceKind,
    Pen,
};
use ciris_persist::ask::seats::{devices_of, person_of_key, row_concluded};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::collections::{BTreeMap, BTreeSet};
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

async fn person_at(dsn: &str, ty: &str) -> Person {
    let seed = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "contacts").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("contacts-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("contacts".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &[ty], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
        key,
    }
}

async fn person(ty: &str) -> Person {
    person_at("sqlite::memory:", ty).await
}

async fn sign(p: &Person, d: &Draft) -> Vec<u8> {
    p.engine.sign_draft(d).await.expect("sign")
}

fn row_of(st: &[u8]) -> RowId {
    RowId::of_statement(st).expect("row id")
}

/// One statement of P's store, in the order it was made.
#[derive(Clone)]
struct Item {
    label: String,
    bytes: Vec<u8>,
    row: RowId,
    /// A `self` row of P's list (what a device row's head stands on).
    on_self: bool,
}

fn word(r: &Result<StatementOutcome, ciris_persist::federation::Error>) -> String {
    match r {
        Ok(StatementOutcome::KeyPlane { new, .. }) => format!("kept (key plane, new {new})"),
        Ok(StatementOutcome::Row { new, .. }) => format!("kept (row, new {new})"),
        Ok(StatementOutcome::Voice { new, .. }) => format!("kept (voice, new {new})"),
        Ok(StatementOutcome::Pending { .. }) => "pending".to_owned(),
        Ok(StatementOutcome::Dropped { .. }) => "dropped".to_owned(),
        Err(e) => format!("refused: {e}"),
    }
}

/// Put into P's store S and remember the item.
async fn put_s(s: &Engine, items: &mut Vec<Item>, label: &str, on_self: bool, bytes: Vec<u8>) {
    let r = s.put_edition2_statement(&bytes, None).await;
    println!("S: {label}: {}", word(&r));
    items.push(Item {
        label: label.to_owned(),
        row: row_of(&bytes),
        bytes,
        on_self,
    });
}

fn template<'a>(p: &'a Person, d2: &'a Person, head: &'a RowId) -> Occurrence<'a> {
    Occurrence {
        kind: OccurrenceKind::DeviceUnderPerson {
            bound_key_types: &["user"],
        },
        identity_key_id: &p.pen.iss,
        occurrence_key_id: &d2.pen.iss,
        device_class: "phone",
        asserted_at_ms: 3_000,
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
    }
}

/// A binding of `node` by `p`, voiced by the node, put into S.
async fn bind(
    s: &Engine,
    items: &mut Vec<Item>,
    p: &Person,
    node: &Person,
    at: &BindingScope<'_>,
    to: Option<&Addressed<'_>>,
    ts: u64,
    label: &str,
) {
    let d = owner_binding_for(
        &p.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        at,
        to,
        ts,
    )
    .expect("binding draft");
    let by_p = sign(p, &d).await;
    let v = further_voice(&by_p, &node.pen).expect("node voice");
    let by_n = sign(node, &v).await;
    put_s(s, items, &format!("{label}, P's voice"), false, by_p).await;
    put_s(s, items, &format!("{label}, node's voice"), false, by_n).await;
}

/// What a reader reads of P's devices.
async fn read_back(
    who: &str,
    r: &Engine,
    p: &Person,
    d2: &Person,
    names: &BTreeMap<RowId, String>,
    waits: &[(String, Vec<RowId>)],
) -> (Option<BTreeSet<String>>, Option<Option<String>>) {
    let dir = r.federation_directory();
    let show = |ids: &[RowId]| -> String {
        ids.iter()
            .map(|i| {
                names
                    .get(i)
                    .cloned()
                    .unwrap_or_else(|| format!("an unknown row {}", hex::encode(&i.0[..4])))
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let devices = match devices_of(
        dir.as_ref(),
        &p.pen.iss,
        false,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    {
        Ok(v) => {
            let keys: BTreeSet<String> = v.into_iter().map(|d| d.key).collect();
            let names_of: Vec<&str> = keys
                .iter()
                .map(|k| {
                    if *k == p.pen.iss {
                        "D1"
                    } else if *k == d2.pen.iss {
                        "D2"
                    } else {
                        "another key"
                    }
                })
                .collect();
            if waits.is_empty() {
                println!("{who}: devices_of(P, ciris_persist::ask::seats::Reader::Everyone) = {names_of:?} (no row of this reader waits)");
            } else {
                let on: Vec<&str> = waits.iter().map(|(l, _)| l.as_str()).collect();
                println!(
                    "{who}: devices_of(P, ciris_persist::ask::seats::Reader::Everyone) = {names_of:?}, a clean answer with no sign of a gap, \
                     while these rows wait: {on:?}"
                );
            }
            Some(keys)
        }
        Err(ciris_persist::ask::seats::AskError::Waiting {
            lacks,
            not_presentable,
        }) => {
            let np: Vec<RowId> = not_presentable.iter().map(|(i, _)| *i).collect();
            println!(
                "{who}: devices_of(P, ciris_persist::ask::seats::Reader::Everyone) WAITS: lacks [{}], held but not presentable [{}]",
                show(&lacks),
                show(&np)
            );
            None
        }
        Err(e) => {
            println!(
                "{who}: devices_of(P, ciris_persist::ask::seats::Reader::Everyone) failed: {e:?}"
            );
            None
        }
    };
    let person = match person_of_key(
        dir.as_ref(),
        &d2.pen.iss,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    {
        Ok(Some(k)) => {
            let who_is = if k == p.pen.iss { "P" } else { "someone else" };
            println!(
                "{who}: person_of_key(D2, ciris_persist::ask::seats::Reader::Everyone, ciris_persist::ask::seats::Reader::Everyone) = {who_is}"
            );
            Some(Some(k))
        }
        Ok(None) => {
            println!(
                "{who}: person_of_key(D2, ciris_persist::ask::seats::Reader::Everyone, ciris_persist::ask::seats::Reader::Everyone) = nobody"
            );
            Some(None)
        }
        Err(e) => {
            println!("{who}: person_of_key(D2, ciris_persist::ask::seats::Reader::Everyone, ciris_persist::ask::seats::Reader::Everyone) failed or waits: {e:?}");
            None
        }
    };
    (devices, person)
}

/// Hand `to` the rows of `items[from..]` that `may_receive` answers `Yes`
/// for, plus (with `behind`) every `self` row of P's list, in order. Returns
/// the rows now held that name a row `to` does not hold (`ask::admit::lacks`).
async fn deliver(
    s: &Engine,
    items: &[Item],
    from: usize,
    to: &Person,
    who: &str,
    behind: bool,
    names: &BTreeMap<RowId, String>,
) -> Vec<(String, Vec<RowId>)> {
    let dir = s.federation_directory();
    let to_dir = to.engine.federation_directory();
    let mut waits = Vec::new();
    for it in &items[from..] {
        let m = may_receive(dir.as_ref(), &it.row, &to.pen.iss).await;
        let yes = matches!(m, Ok(MayReceive::Yes));
        let handed = yes || (behind && it.on_self);
        if handed {
            let r = to.engine.put_edition2_statement(&it.bytes, None).await;
            println!(
                "{who}: {}: may_receive {m:?}{}; the door: {}",
                it.label,
                if yes { "" } else { ", handed behind the head" },
                word(&r)
            );
            if let Ok(lacked) = ciris_persist::ask::admit::lacks(to_dir.as_ref(), &it.row).await {
                if !lacked.is_empty() {
                    let on: Vec<String> = lacked
                        .iter()
                        .map(|i| {
                            names.get(i).cloned().unwrap_or_else(|| {
                                format!("an unknown row {}", hex::encode(&i.0[..4]))
                            })
                        })
                        .collect();
                    println!("{who}: {}: WAITS, lacks [{}]", it.label, on.join(", "));
                    waits.push((it.label.clone(), lacked));
                }
            }
        } else {
            println!("{who}: {}: may_receive {m:?}; not handed over", it.label);
        }
    }
    waits
}

/// The rows of `items[from..]` that `may_receive` hands to `to` and that have
/// not concluded in `to`'s store (printed; returned as failures when `strict`).
async fn unconcluded_at(
    s: &Engine,
    items: &[Item],
    from: usize,
    to: &Person,
    who: &str,
    only_addressed: bool,
) -> Vec<String> {
    let dir = s.federation_directory();
    let to_dir = to.engine.federation_directory();
    let mut out = Vec::new();
    for it in &items[from..] {
        if only_addressed && !it.label.starts_with("planned") {
            continue;
        }
        if !matches!(
            may_receive(dir.as_ref(), &it.row, &to.pen.iss).await,
            Ok(MayReceive::Yes)
        ) {
            continue;
        }
        let c = row_concluded(to_dir.as_ref(), &it.row).await;
        println!(
            "{who} holds only addressed rows: {} concluded: {c:?}",
            it.label
        );
        if !matches!(c, Ok(true)) {
            out.push(format!("{who}: {} did not conclude: {c:?}", it.label));
        }
    }
    out
}

async fn run(dsns: [String; 4]) -> Vec<String> {
    let s_node = person_at(&dsns[0], "node").await;
    let s = &s_node.engine;
    let c = person_at(&dsns[1], "user").await;
    let c2 = person_at(&dsns[2], "user").await;
    let m = person_at(&dsns[3], "user").await;
    let p = person("user").await; // D1
    let d2 = person("user").await;
    let d3 = person("user").await;
    let (n, n2, n3) = (
        person("node").await,
        person("node").await,
        person("node").await,
    );
    let mut items: Vec<Item> = Vec::new();
    // S is P's own node: bound to P at `self`, so its door passes the
    // addressed rows P signs (the recipient test of CC 6.1.9).
    put_s(
        s,
        &mut items,
        "S's key record",
        false,
        s_node.record.clone(),
    )
    .await;

    for (label, who) in [
        ("P's key record", &p),
        ("C's key record", &c),
        ("C2's key record", &c2),
        ("M's key record", &m),
        ("N's key record", &n),
        ("N2's key record", &n2),
        ("N3's key record", &n3),
    ] {
        put_s(
            s,
            &mut items,
            label,
            label.starts_with("P's"),
            who.record.clone(),
        )
        .await;
    }
    let p_rec = row_of(&p.record);
    bind(
        s,
        &mut items,
        &p,
        &s_node,
        &BindingScope::SelfScope,
        None,
        1_500,
        "S bound to P",
    )
    .await;

    // D2 lands at `self`: its record issued by P, then P's voice and D2's.
    let rec = key_record(&KeyRecord {
        key: &d2.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&p.pen.iss),
    })
    .expect("D2's record draft");
    let d2_rec = sign(&d2, &rec).await;
    let d2_rec_row = row_of(&d2_rec);
    put_s(s, &mut items, "D2's key record (issued by P)", true, d2_rec).await;
    let add = occurrence(&p.pen, &template(&p, &d2, &p_rec)).expect("D2's add");
    let add_p = sign(&p, &add).await;
    let add_d = sign(&d2, &further_voice(&add_p, &d2.pen).expect("voice")).await;
    let add_row = row_of(&add_p);
    put_s(s, &mut items, "D2's add at self, P's voice", true, add_p).await;
    put_s(s, &mut items, "D2's add at self, D2's voice", true, add_d).await;
    // D3 lands after D2 (its add names D2's add as the newest place).
    let rec3 = key_record(&KeyRecord {
        key: &d3.key,
        identity_types: &["user"],
        asserted_at_ms: 1_100,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&p.pen.iss),
    })
    .expect("D3's record draft");
    let d3_rec = sign(&d3, &rec3).await;
    let d3_rec_row = row_of(&d3_rec);
    put_s(s, &mut items, "D3's key record (issued by P)", true, d3_rec).await;
    let mut t3 = template(&p, &d3, &add_row);
    // the newest place of the list, later than D2's
    t3.asserted_at_ms = 3_500;
    let c3 = [d3_rec_row.0];
    t3.cites = &c3;
    let add3 = occurrence(&p.pen, &t3).expect("D3's add");
    let add3_p = sign(&p, &add3).await;
    let add3_d = sign(&d3, &further_voice(&add3_p, &d3.pen).expect("voice")).await;
    let add3_row = row_of(&add3_p);
    put_s(s, &mut items, "D3's add at self, P's voice", true, add3_p).await;
    put_s(s, &mut items, "D3's add at self, D3's voice", true, add3_d).await;
    // The list has two devices when D3 is added: D2, the other one, assents.
    let yes3 = roster_vote(
        d2.engine.federation_directory().as_ref(),
        &d2.pen,
        VoteState::Assent,
        &p.pen.iss,
        &add3_row.0,
        &p.pen.iss,
        None,
        3_501,
    )
    .await
    .expect("D2's assent to D3's add");
    let yes3 = sign(&d2, &yes3).await;
    let _yes3_row = row_of(&yes3);
    put_s(s, &mut items, "D3's add at self, D2's assent", true, yes3).await;
    let dir_s = s.federation_directory();
    println!(
        "S: D2's add has landed: {:?}",
        row_concluded(dir_s.as_ref(), &add_row).await
    );

    println!(
        "S: D3's add has landed: {:?}",
        row_concluded(dir_s.as_ref(), &add3_row).await
    );
    let mut set_up: Vec<String> = Vec::new();
    if !matches!(row_concluded(dir_s.as_ref(), &add3_row).await, Ok(true)) {
        set_up.push(
            "SET-UP: D3's add has not landed at S, so no later answer means anything".to_owned(),
        );
    }
    match devices_of(dir_s.as_ref(), &p.pen.iss, false, ciris_persist::ask::seats::Reader::Everyone).await {
        Ok(v) => println!(
            "S: devices_of(P, ciris_persist::ask::seats::Reader::Everyone) = {} devices, D2 listed {}, D3 listed {}",
            v.len(),
            v.iter().any(|d| d.key == d2.pen.iss),
            v.iter().any(|d| d.key == d3.pen.iss)
        ),
        Err(e) => println!("S: devices_of(P, ciris_persist::ask::seats::Reader::Everyone) failed: {e:?}"),
    }

    // The household: P and M found a family; N3 is bound at it.
    let founders = [
        Founder {
            key: p.pen.iss.clone(),
            role: None,
        },
        Founder {
            key: m.pen.iss.clone(),
            role: None,
        },
    ];
    let nonce = fresh();
    let fam = found_room(
        &p.pen,
        &Founding {
            kind: GroupKind::Family,
            name: "household",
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
    .expect("found the family");
    let fam_p = sign(&p, &fam.draft).await;
    let fam_m = sign(&m, &further_voice(&fam_p, &m.pen).expect("voice")).await;
    put_s(
        s,
        &mut items,
        "the family's founding, P's voice",
        false,
        fam_p,
    )
    .await;
    put_s(
        s,
        &mut items,
        "the family's founding, M's voice",
        false,
        fam_m,
    )
    .await;

    // The bindings.
    bind(
        s,
        &mut items,
        &p,
        &n,
        &BindingScope::SelfScope,
        Some(&Addressed {
            contact: &c.pen.iss,
            contact_code: None,
        }),
        2_100,
        "N bound to C (addressed)",
    )
    .await;
    bind(
        s,
        &mut items,
        &p,
        &n2,
        &BindingScope::SelfScope,
        Some(&Addressed {
            contact: &c2.pen.iss,
            contact_code: None,
        }),
        2_200,
        "N2 bound to C2 (addressed)",
    )
    .await;
    bind(
        s,
        &mut items,
        &p,
        &n3,
        &BindingScope::Family(&fam.group),
        None,
        2_300,
        "N3 bound at the family",
    )
    .await;

    // 1. The planner, the real one, asked what P owes.
    let plan = plan_occurrences(dir_s.as_ref(), &p.pen.iss, &[])
        .await
        .expect("the plan");
    println!("PLAN owed: {:?}", plan.owed);
    println!("PLAN withdrawals: {:?}", plan.withdrawals);
    for owed in &plan.owed {
        let dev = if owed.device == d3.pen.iss {
            (&d3, "D3")
        } else if owed.device == d2.pen.iss {
            (&d2, "D2")
        } else {
            println!(
                "PLAN: owed for a device that is neither D2 nor D3: {}",
                owed.device
            );
            continue;
        };
        let cc = [d3_rec_row.0];
        let planned_head = owed.heads.first().map_or(p_rec, |h| RowId(*h));
        let mut t = template(&p, dev.0, &planned_head);
        if dev.1 == "D3" {
            t.asserted_at_ms = 3_500;
            t.cites = &cc;
        }
        let label = format!("planned occurrence of {} at {:?}", dev.1, owed.scope);
        let d = match owed.draft(&p.pen, &t).expect("the draft") {
            PlannedDraft::Row(d) => d,
            PlannedDraft::Addressed { draft, .. } => draft,
        };
        let by_p = sign(&p, &d).await;
        let by_d = sign(dev.0, &further_voice(&by_p, &dev.0.pen).expect("voice")).await;
        put_s(s, &mut items, &format!("{label}, P's voice"), false, by_p).await;
        put_s(
            s,
            &mut items,
            &format!("{label}, {}'s voice", dev.1),
            false,
            by_d,
        )
        .await;
    }
    let mut names: BTreeMap<RowId, String> = BTreeMap::new();
    for it in &items {
        names.entry(it.row).or_insert_with(|| it.label.clone());
    }

    // Deliver: each reader what `may_receive` allows; C2 also the self rows.
    let mut w_c = deliver(s, &items, 0, &c, "C", false, &names).await;
    let mut w_c2 = deliver(s, &items, 0, &c2, "C2", true, &names).await;
    let mut w_m = deliver(s, &items, 0, &m, "M", false, &names).await;
    let mut seen = items.len();
    let mut c_fails = unconcluded_at(s, &items, 0, &c, "C", true).await;
    println!("=== with D2 landed ===");
    let (_, _) = read_back("C", &c.engine, &p, &d2, &names, &w_c).await;
    let (c2_dev, c2_person) = read_back("C2", &c2.engine, &p, &d2, &names, &w_c2).await;
    let (_, _) = read_back("M", &m.engine, &p, &d2, &names, &w_m).await;
    let both: BTreeSet<String> = [p.pen.iss.clone(), d2.pen.iss.clone(), d3.pen.iss.clone()].into();
    let only_d1: BTreeSet<String> = [p.pen.iss.clone(), d3.pen.iss.clone()].into();
    println!(
        "NOTE: C and M are print-only here. CC has ruled that household members are owed the list \
         too and Kernel is building the function that decides which rows; the right answer for M \
         and C is then the same as for C2 (D1, D2, D3 before; D1, D3 after)."
    );
    let c2_first = (
        c2_dev == Some(both.clone()),
        c2_person == Some(Some(p.pen.iss.clone())),
    );

    match devices_of(dir_s.as_ref(), &p.pen.iss, false, ciris_persist::ask::seats::Reader::Everyone).await {
        Ok(v) => println!(
            "S: before the removal, after the placed occurrences: devices_of(P, ciris_persist::ask::seats::Reader::Everyone) = {} devices, D2 {}, D3 {}",
            v.len(),
            v.iter().any(|d| d.key == d2.pen.iss),
            v.iter().any(|d| d.key == d3.pen.iss)
        ),
        Err(e) => println!("S: before the removal: devices_of(P, ciris_persist::ask::seats::Reader::Everyone) failed: {e:?}"),
    }
    // 3. D2 leaves the list at `self` (P proposes, D2 assents) and lands.
    let plan_e = plan_evictions(
        dir_s.as_ref(),
        &p.pen.iss,
        &[],
        std::slice::from_ref(&d2.pen.iss),
    )
    .await
    .expect("the eviction plan");
    let w_self = plan_e
        .withdrawals
        .iter()
        .find(|w| w.device == d2.pen.iss && w.scope == OwedScope::SelfScope)
        .expect("the planner owes D2's removal at self");
    let ev_cites = [p_rec.0, d2_rec_row.0, add_row.0, d3_rec_row.0, add3_row.0];
    let ev = match w_self
        .draft(
            &p.pen,
            &Eviction {
                placement: GrantPlacement::SelfScope,
                identity_key_id: &p.pen.iss,
                occurrence_key_id: &d2.pen.iss,
                author: None,
                for_key_id: None,
                revoked_at_ms: 6_000,
                effective_at_ms: 6_000,
                head: &w_self.heads[0],
                further_heads: &[],
                cites: &ev_cites,
                trusted_through: &[],
                asserted_at_ms: 6_000,
            },
        )
        .expect("the eviction")
    {
        PlannedDraft::Row(d) => d,
        PlannedDraft::Addressed { draft, .. } => draft,
    };
    let ev_p = sign(&p, &ev).await;
    let ev_row = row_of(&ev_p);
    let vote = roster_vote(
        d3.engine.federation_directory().as_ref(),
        &d3.pen,
        VoteState::Assent,
        &p.pen.iss,
        &ev_row.0,
        &p.pen.iss,
        None,
        6_001,
    )
    .await
    .expect("D2's assent");
    let ev_d = sign(&d3, &vote).await;
    put_s(
        s,
        &mut items,
        "D2's eviction at self, P's proposal",
        true,
        ev_p,
    )
    .await;
    put_s(
        s,
        &mut items,
        "D2's eviction at self, D3's assent",
        true,
        ev_d,
    )
    .await;
    println!(
        "S: D2's eviction has landed: {:?}",
        row_concluded(dir_s.as_ref(), &ev_row).await
    );
    println!(
        "S: D2's eviction, read: {:?}; lacks {:?}; devices_of(P, ciris_persist::ask::seats::Reader::Everyone) now {:?}",
        ciris_persist::ask::seats::row_reading(dir_s.as_ref(), &ev_row).await,
        ciris_persist::ask::admit::lacks(dir_s.as_ref(), &ev_row).await,
        devices_of(dir_s.as_ref(), &p.pen.iss, false, ciris_persist::ask::seats::Reader::Everyone)
            .await
            .map(|v| v.len())
    );
    let plan = plan_occurrences(dir_s.as_ref(), &p.pen.iss, &[])
        .await
        .expect("the second plan");
    println!("PLAN owed: {:?}", plan.owed);
    println!("PLAN withdrawals: {:?}", plan.withdrawals);
    for w in &plan.withdrawals {
        let in_force = w.heads.first().copied().unwrap_or(ev_row.0);
        let t = Eviction {
            placement: GrantPlacement::SelfScope,
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &d2.pen.iss,
            author: None,
            for_key_id: None,
            revoked_at_ms: 7_000,
            effective_at_ms: 7_000,
            head: &in_force,
            further_heads: &[],
            cites: &[p_rec.0],
            trusted_through: &[],
            asserted_at_ms: 7_000,
        };
        let label = format!("planned withdrawal at {:?}", w.scope);
        let d = match w.draft(&p.pen, &t).expect("the draft") {
            PlannedDraft::Row(d) => d,
            PlannedDraft::Addressed { draft, .. } => draft,
        };
        let st = sign(&p, &d).await;
        put_s(s, &mut items, &label, false, st).await;
    }
    for it in &items {
        names.entry(it.row).or_insert_with(|| it.label.clone());
    }
    w_c.extend(deliver(s, &items, seen, &c, "C", false, &names).await);
    c_fails.extend(unconcluded_at(s, &items, seen, &c, "C", true).await);
    w_c2.extend(deliver(s, &items, seen, &c2, "C2", true, &names).await);
    w_m.extend(deliver(s, &items, seen, &m, "M", false, &names).await);
    seen = items.len();
    let _ = seen;
    println!("=== with D2 removed ===");
    let (_, _) = read_back("C", &c.engine, &p, &d2, &names, &w_c).await;
    let (c2_dev2, c2_person2) = read_back("C2", &c2.engine, &p, &d2, &names, &w_c2).await;
    let (_, _) = read_back("M", &m.engine, &p, &d2, &names, &w_m).await;

    // What is asserted: the reader who is handed the self rows reads the list.
    let mut fails = set_up;
    fails.extend(c_fails);
    if c2_first != (true, true) {
        fails.push(format!(
            "C2 (handed the self rows) must read D1, D2 and D3, and D2 as P's: devices ok {}, person ok {}",
            c2_first.0, c2_first.1
        ));
    }
    if c2_dev2 != Some(only_d1) {
        fails.push(format!(
            "C2 must read D1 and D3 after the removal, read {c2_dev2:?}"
        ));
    }
    if c2_person2 == Some(Some(p.pen.iss.clone())) {
        fails.push("C2 must no longer read D2 as P's after the removal".to_owned());
    }
    fails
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
#[ignore = "63.1.0: addressed copies of list rows never conclude at a contact; contacts read the list itself (list_owed_contact)"]
fn sqlite_contacts_and_devices() {
    big(|| async {
        let fails = run(std::array::from_fn(|_| "sqlite::memory:".to_owned())).await;
        assert!(fails.is_empty(), "{}", fails.join("\n"));
    });
}

#[cfg(feature = "postgres")]
#[test]
#[ignore = "63.1.0: addressed copies of list rows never conclude at a contact; contacts read the list itself (list_owed_contact)"]
fn postgres_contacts_and_devices() {
    big(|| async {
        let mut dbs: Vec<(String, String, String)> = Vec::new();
        for _ in 0..4 {
            let Some(d) = fresh_pg::fresh_pg().await else {
                eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                for (_, base, name) in dbs {
                    fresh_pg::drop_pg(&base, &name).await;
                }
                return;
            };
            dbs.push(d);
        }
        let dsns: [String; 4] = std::array::from_fn(|i| dbs[i].0.clone());
        let fails = run(dsns).await;
        for (_, base, name) in dbs {
            fresh_pg::drop_pg(&base, &name).await;
        }
        assert!(fails.is_empty(), "{}", fails.join("\n"));
    });
}
