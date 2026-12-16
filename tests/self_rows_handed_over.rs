//! What a node's statement door keeps of a `self` row that belongs to another
//! person, handed over directly, and what its reads then say of it. Person P
//! has a second key D2 (its key record issued by P, its `identity:occurrence`
//! signed by both) and a node N2 that P owns through an owner binding; all of
//! it is placed at `self` with no `for_key_id`. The store is contact C's
//! node's, which holds none of it. The outcomes are asserted from reading the
//! door; the ones marked GUESS were not read from code. Both backends:
//! postgres runs on databases of its own when `CIRIS_PERSIST_TEST_PG_URL` is
//! set.
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::audience::{may_receive, owned_nodes};
use ciris_persist::ask::produce::{
    further_voice, key_record, occurrence, owner_binding, BindingScope, KeyRecord, Occurrence,
    OccurrenceKind, Pen,
};
use ciris_persist::ask::seats::{devices_of, person_of_key};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
    key: ciris_crypto::composite::CompositePublicKey,
}

/// A person (or node) with a store of its own at `dsn`.
async fn person(dsn: &str, ty: &str) -> Person {
    let mut seed = [0u8; 32];
    seed[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    seed[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "self-rows").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("self-rows-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("self-rows".into()),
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

/// One person's rows, in the order they are made.
struct Cast {
    p: Person,
    d2: Person,
    n2: Person,
    rows: Vec<(&'static str, Vec<u8>)>,
    occurrence: RowId,
    binding: RowId,
}

async fn cast() -> Cast {
    let mem = "sqlite::memory:";
    let p = person(mem, "user").await;
    let d2 = person(mem, "user").await;
    let n2 = person(mem, "node").await;
    let p_head = RowId::of_statement(&p.record).expect("row");
    // D2's key record, issued by P.
    let rec = key_record(&KeyRecord {
        key: &d2.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&p.pen.iss),
    })
    .expect("record draft");
    let d2_record = d2.engine.sign_draft(&rec).await.expect("D2 signs");
    let d2_record_row = RowId::of_statement(&d2_record).expect("row");
    // D2's occurrence at `self`, no `for_key_id`: P's voice, then D2's.
    let occ = occurrence(
        &p.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &d2.pen.iss,
            device_class: "phone",
            asserted_at_ms: 2_000,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &p_head.0,
            further_heads: &[],
            cites: &[d2_record_row.0],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("occurrence draft");
    let by_p = p.engine.sign_draft(&occ).await.expect("P signs");
    let by_d2 = d2
        .engine
        .sign_draft(&further_voice(&by_p, &d2.pen).expect("voice"))
        .await
        .expect("D2 signs");
    // N2's owner binding, signed by P and voiced by N2, at `self`.
    let bd = owner_binding(
        &p.pen,
        &n2.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::SelfScope,
        3_000,
    )
    .expect("binding");
    let b_p = p.engine.sign_draft(&bd).await.expect("P signs");
    let b_n = n2
        .engine
        .sign_draft(&further_voice(&b_p, &n2.pen).expect("voice"))
        .await
        .expect("N2 signs");
    let occurrence = RowId::of_statement(&by_p).expect("row");
    let binding = RowId::of_statement(&b_p).expect("row");
    let rows = vec![
        ("P's key record", p.record.clone()),
        ("D2's key record", d2_record),
        ("N2's key record", n2.record.clone()),
        ("D2's occurrence, P's voice", by_p),
        ("D2's occurrence, D2's voice", by_d2),
        ("N2's owner binding, P's voice", b_p),
        ("N2's owner binding, N2's voice", b_n),
    ];
    Cast {
        p,
        d2,
        n2,
        rows,
        occurrence,
        binding,
    }
}

/// What the door did with one put, in words.
fn named(r: &Result<StatementOutcome, ciris_persist::federation::Error>) -> String {
    match r {
        Ok(StatementOutcome::KeyPlane { new, .. }) => format!("kept (key plane, new {new})"),
        Ok(StatementOutcome::Row { new, .. }) => format!("kept (row, new {new})"),
        Ok(StatementOutcome::Voice { new, .. }) => format!("kept (voice, new {new})"),
        Ok(StatementOutcome::Pending { .. }) => "pending".to_owned(),
        Ok(StatementOutcome::Dropped { .. }) => "dropped".to_owned(),
        Err(e) => format!("refused: {e}"),
    }
}

/// The class of an answer: kept, pending, dropped or refused.
fn class(r: &Result<StatementOutcome, ciris_persist::federation::Error>) -> &'static str {
    match r {
        Ok(StatementOutcome::Pending { .. }) => "pending",
        Ok(StatementOutcome::Dropped { .. }) => "dropped",
        Ok(_) => "kept",
        Err(_) => "refused",
    }
}

/// Put `rows` into `store` in the given order, printing each outcome.
async fn hand_over(
    store: &Engine,
    label: &str,
    rows: &[&(&'static str, Vec<u8>)],
) -> Vec<(&'static str, &'static str)> {
    let mut out = Vec::new();
    for (step, st) in rows {
        let r = store.put_edition2_statement(st, None).await;
        println!("{label}: {step}: {}", named(&r));
        out.push((*step, class(&r)));
    }
    out
}

/// Record a difference and go on: the test fails once, at its end, listing all.
macro_rules! check {
    ($fails:expr, $cond:expr, $($msg:tt)+) => {
        if !$cond {
            let m = format!($($msg)+);
            println!("DIFFERS: {m}");
            $fails.push(m);
        }
    };
}

async fn a_self_row_of_another_person_handed_over(dsns: [String; 3]) {
    let mut fails: Vec<String> = Vec::new();
    let c1 = person(&dsns[0], "node").await;
    let c2 = person(&dsns[1], "node").await;
    let c3 = person(&dsns[2], "node").await;
    let t = person("sqlite::memory:", "node").await;
    let other = person("sqlite::memory:", "node").await;
    let c = cast().await;

    // 1. In order: every step is kept. (From reading `refuse_not_recipient`,
    // which looks only at rows with `for_key_id`; GUESS that no other gate
    // refuses a `self` row of another person.)
    let in_order: Vec<_> = c.rows.iter().collect();
    let got = hand_over(&c1.engine, "in order", &in_order).await;
    // A device's key record issued by its person waits until the device has
    // its place: pending at that step, every other step kept.
    for (step, answer) in &got {
        let expected = if *step == "D2's key record" {
            "pending"
        } else {
            "kept"
        };
        check!(
            fails,
            *answer == expected,
            "in order: {step}: expected {expected}, got {answer}"
        );
    }
    // A key record issued by a person is read in ITS OWN causal past, which
    // names no occurrence of the key, so it stays "pending" however often it
    // is put again; the device is proven by its occurrence (below: D2 is read
    // as P's device), and every key record issued by a person answers so.
    // Put again after D2 has its place: printed, not asserted (the answer of
    // a second put and whether the key is usable are read below).
    let again = c1.engine.put_edition2_statement(&c.rows[1].1, None).await;
    println!("in order: D2's key record, put again: {}", named(&again));
    // A row D2 signs for P, put after D2's place is held: a claim of a node
    // (owner binding, P as the signer's person, D2's key as the pen).
    let n3 = person("sqlite::memory:", "node").await;
    let d2_as_p = Pen {
        kid: c.d2.pen.kid,
        iss: c.p.pen.iss.clone(),
    };
    let bd3 = owner_binding(
        &d2_as_p,
        &n3.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::SelfScope,
        4_000,
    )
    .expect("binding");
    let b3_d2 = c.d2.engine.sign_draft(&bd3).await.expect("D2 signs");
    let b3_n3 = n3
        .engine
        .sign_draft(&further_voice(&b3_d2, &n3.pen).expect("voice"))
        .await
        .expect("N3 signs");
    let r = c1.engine.put_edition2_statement(&n3.record, None).await;
    println!("in order: N3's key record: {}", named(&r));
    let r = c1.engine.put_edition2_statement(&b3_d2, None).await;
    println!(
        "in order: a node claimed by D2 for P, D2's voice: {}",
        named(&r)
    );
    check!(
        fails,
        class(&r) == "kept",
        "in order: a row D2 signs for P is kept: {}",
        named(&r)
    );
    let r = c1.engine.put_edition2_statement(&b3_n3, None).await;
    println!(
        "in order: a node claimed by D2 for P, N3's voice: {}",
        named(&r)
    );
    {
        let dir = c1.engine.federation_directory();
        let owned = owned_nodes(dir.as_ref(), &c.p.pen.iss)
            .await
            .expect("owned");
        let has = owned.iter().any(|o| o.node == n3.pen.iss);
        println!("in order: the node claimed by D2 is read as P's: {has}");
        let b3_row = RowId::of_statement(&b3_d2).expect("row");
        let n2_row = c.binding;
        let kid_d2 = c.d2.pen.iss.clone();
        let kid_p = c.p.pen.iss.clone();
        let v = ciris_persist::ask::party::statement_voice_at(
            dir.as_ref(),
            &b3_row,
            &kid_d2,
            &kid_p,
            false,
        )
        .await;
        println!("in order: the voice of D2's claim, read as D2 for P: {v:?}");
        let v = ciris_persist::ask::party::statement_voice_at(
            dir.as_ref(),
            &n2_row,
            &kid_p,
            &kid_p,
            false,
        )
        .await;
        println!("in order: the voice of P's own claim (control), read as P: {v:?}");
        let l = ciris_persist::ask::admit::lacks(dir.as_ref(), &b3_row).await;
        println!("in order: what D2's claim lacks: {l:?}");
        let dv = devices_of(dir.as_ref(), &c.p.pen.iss, false).await;
        println!(
            "in order: devices_of(P) after the claim: {:?}",
            dv.map(|v| v.len())
        );
        println!(
            "OPEN (with Kernel's release): a node claimed by D2 for P is read as P's; \
             expected true, today {has} (the binding names no place of D2, so its voice reads KidNotOfIss)"
        );
    }
    // In reverse, on a store of its own: the outcomes are printed; the state
    // after is asserted to be the one in order (GUESS).
    let reversed: Vec<_> = c.rows.iter().rev().collect();
    hand_over(&c2.engine, "reverse", &reversed).await;
    // Rows handed over again, in order, on the store that had them reversed:
    // whatever waited is now kept.
    hand_over(&c2.engine, "reverse, then in order", &in_order).await;

    for (label, store) in [
        ("in order", &c1.engine),
        ("reverse then in order", &c2.engine),
    ] {
        let dir = store.federation_directory();
        // 2. D2 reads as P's device (GUESS).
        let devices = devices_of(dir.as_ref(), &c.p.pen.iss, false)
            .await
            .expect("devices");
        println!(
            "{label}: devices of P = {:?}",
            devices.iter().map(|d| d.key.clone()).collect::<Vec<_>>()
        );
        check!(
            fails,
            devices.iter().any(|d| d.key == c.d2.pen.iss),
            "{label}: D2 is read as P's device"
        );
        let person = person_of_key(dir.as_ref(), &c.d2.pen.iss)
            .await
            .expect("person");
        println!("{label}: person of D2 = {person:?}");
        check!(
            fails,
            person.as_deref() == Some(c.p.pen.iss.as_str()),
            "{label}: D2 is P's: {person:?}"
        );
        // 3. N2 is P's node (GUESS).
        let owned = owned_nodes(dir.as_ref(), &c.p.pen.iss)
            .await
            .expect("owned nodes");
        println!(
            "{label}: nodes of P = {:?}",
            owned.iter().map(|o| o.node.clone()).collect::<Vec<_>>()
        );
        check!(
            fails,
            owned.iter().any(|o| o.node == c.n2.pen.iss),
            "{label}: N2 is listed as P's node"
        );
        // 4. C's node passes none of it on: No for a third person's node and
        // for a contact of C's own.
        for (what, row) in [
            ("D2's occurrence", c.occurrence),
            ("N2's binding", c.binding),
        ] {
            for (who, peer) in [("a third person's node", &t), ("another contact", &other)] {
                let m = may_receive(dir.as_ref(), &row, &peer.pen.iss).await;
                println!("{label}: may_receive {what} to {who} = {m:?}");
                check!(
                    fails,
                    matches!(m, Ok(ciris_persist::ask::audience::MayReceive::No)),
                    "{label}: {what} is not passed to {who}: {m:?}"
                );
            }
        }
    }

    // 5. A stranger's rows, nothing to do with C: the same puts, recorded.
    let s = cast().await;
    let s_rows: Vec<_> = s.rows.iter().collect();
    let got = hand_over(&c3.engine, "stranger", &s_rows).await;
    println!(
        "stranger: {} of {} puts kept",
        got.iter().filter(|(_, k)| *k == "kept").count(),
        got.len()
    );
    assert!(
        fails.is_empty(),
        "{} differences:\n{}",
        fails.len(),
        fails.join("\n")
    );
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
fn sqlite_a_self_row_of_another_person_handed_over() {
    big(|| {
        a_self_row_of_another_person_handed_over([
            "sqlite::memory:".to_owned(),
            "sqlite::memory:".to_owned(),
            "sqlite::memory:".to_owned(),
        ])
    });
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_a_self_row_of_another_person_handed_over() {
    big(|| async {
        let mut dbs: Vec<(String, String, String)> = Vec::new();
        for _ in 0..3 {
            let Some(d) = fresh_pg::fresh_pg().await else {
                eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                for (_, base, name) in dbs {
                    fresh_pg::drop_pg(&base, &name).await;
                }
                return;
            };
            dbs.push(d);
        }
        let dsns = [dbs[0].0.clone(), dbs[1].0.clone(), dbs[2].0.clone()];
        a_self_row_of_another_person_handed_over(dsns).await;
        for (_, base, name) in dbs {
            fresh_pg::drop_pg(&base, &name).await;
        }
    });
}
