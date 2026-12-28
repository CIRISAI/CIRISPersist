//! Which withdrawal with a past that is not all held makes the answer for a
//! row wait: one by a person who may withdraw the row (its author, a key that
//! signed it, a subject it names, the owner of the agent that signed it), on
//! any of that person's devices. Any other makes nothing wait. Both backends;
//! postgres runs when `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(feature = "sqlite")]

#[macro_use]
#[path = "common/unread_world.rs"]
mod unread_world;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::accord_root::owner_of;
use ciris_persist::ask::disclosures::{admitted_withdrawal, cut_if_withdrawn, Cut};
use ciris_persist::ask::produce::{
    claim_withdraw, device_grant, further_voice, key_record, occurrence, owner_binding,
    BindingScope, DeviceGrant, KeyRecord, Occurrence, OccurrenceKind, Pen,
};
use ciris_persist::ask::rows::{load_row, Loaded};
use ciris_persist::ask::withdrawals::{withdrawals_naming, withdrawn_held, Withdrawn};
use ciris_persist::federation::edition2::emit::{family_of_statement, key_record_draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::{BackendDispatch, Engine};
use ed25519_dalek::SigningKey;
use std::sync::Arc;
use unread_world::{assert_proven, fresh, person, put, redraft, sign, with_also_cites, Person};

/// A row id no store holds.
const UNHELD: [u8; 32] = [0x5a; 32];

/// A fresh agent key and its own record.
async fn agent(dsn: &str) -> Person {
    typed(dsn, "agent").await
}

/// A fresh key and its own record, of one identity type.
async fn typed(dsn: &str, identity_type: &str) -> Person {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "waits-for").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("waits-for-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("waits-for".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec = key_record_draft(&key, &[identity_type], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
        key,
    }
}

/// A person with a second device, both keys held; the device's add.
async fn with_device(store: &Engine, dsn: &str) -> (Person, Person, RowId) {
    let p = person(dsn).await;
    let dev = person(dsn).await;
    let head = put(store, &p.record, "the person's record").await;
    let rec = sign(
        &dev,
        &key_record(&KeyRecord {
            key: &dev.key,
            identity_types: &["user"],
            asserted_at_ms: 1_000,
            valid_until_ms: None,
            evidence: None,
            room: None,
            issuer: Some(&p.pen.iss),
        })
        .expect("device record"),
    )
    .await;
    let rec_id = put(store, &rec, "the device's record").await;
    let add = occurrence(
        &p.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &dev.pen.iss,
            device_class: "phone",
            asserted_at_ms: 2_000,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head.0,
            further_heads: &[],
            cites: &[rec_id.0],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("the add drafts");
    let by_p = sign(&p, &add).await;
    let by_d = sign(&dev, &further_voice(&by_p, &dev.pen).expect("voice")).await;
    let occ = put(store, &by_p, "the add").await;
    put(store, &by_d, "the device's own voice").await;
    (p, dev, occ)
}

/// `dev` signing as `p`.
fn as_person(p: &Person, dev: &Person) -> Pen {
    Pen {
        kid: dev.pen.kid,
        iss: p.pen.iss.clone(),
    }
}

/// `author`'s grant to `delegate`, headed at `head`: the statement.
async fn grant(author: &Person, delegate: &str, head: &RowId) -> Vec<u8> {
    let d = device_grant(
        &author.pen,
        &DeviceGrant {
            delegate,
            scope: &["message_io"],
            purpose: Some("who a withdrawal waits for"),
            valid_from_ms: None,
            valid_until_ms: 4_000_000_000_000,
            at: BindingScope::SelfScope,
            head: Some(&head.0),
            asserted_at_ms: 4_000,
        },
    )
    .expect("grant draft");
    sign(author, &d).await
}

/// A withdrawal of the grant `target` to `delegate`, by `signer` under `pen`,
/// headed at `head`; with `gap` it also cites a row that is not held.
async fn withdraw(
    (signer, pen): (&Person, &Pen),
    (target, delegate): (&[u8], &str),
    head: &[u8; 32],
    gap: bool,
) -> Vec<u8> {
    let d = claim_withdraw(pen, target, Some(head), 5_000).expect("withdraw draft");
    if !gap {
        return sign(signer, &d).await;
    }
    let (family, _) = family_of_statement(target).expect("the target's family");
    let d = redraft(pen, &d, delegate, "withdraws", &family, |m| {
        with_also_cites(m, &[UNHELD]);
    });
    sign(signer, &d).await
}

/// The store's answer for `target` with `st` held: the withdrawal must be
/// one the reading sees.
async fn answer(store: &Engine, target: &RowId, st: &[u8], label: &str) -> Withdrawn {
    let dir = store.federation_directory();
    let before = withdrawals_naming(dir.as_ref(), target)
        .await
        .expect("read");
    put(store, st, label).await;
    assert_proven(store, st, label).await;
    let after = withdrawals_naming(dir.as_ref(), target)
        .await
        .expect("read");
    assert_eq!(after.len(), before.len() + 1, "{label}: it is read");
    let Loaded::Row(row) = load_row(dir.as_ref(), target).await.expect("read") else {
        panic!("{label}: the target is presented");
    };
    withdrawn_held(dir.as_ref(), &row).await.expect("read")
}

fn waits(got: &Withdrawn) -> bool {
    matches!(got, Err(w) if w.0 == RowId(UNHELD))
}

/// A subject a row names withdraws it on another device: it counts; with a
/// past that is not held the answer waits, naming the missing row.
async fn a_subjects_other_device(dsn: &str) {
    for gap in [false, true] {
        let v = person(dsn).await;
        let store = v.engine.clone();
        let v_head = put(&store, &v.record, "V's record").await;
        let (u, dev, occ) = with_device(&store, dsn).await;
        let target = grant(&v, &u.pen.iss, &v_head).await;
        let id = put(&store, &target, "V's grant to U").await;
        let st = withdraw(
            (&dev, &as_person(&u, &dev)),
            (&target, &u.pen.iss),
            &occ.0,
            gap,
        )
        .await;
        let got = answer(&store, &id, &st, "U's device withdraws").await;
        if gap {
            assert!(waits(&got), "it waits on the missing row: {got:?}");
        } else {
            assert!(matches!(got, Ok(Some(_))), "it counts: {got:?}");
        }
    }
}

/// An agent bound to its owner, and the agent's grant that names the binding.
struct Owned {
    store: Engine,
    owner: Person,
    binding: RowId,
    target: Vec<u8>,
    /// The key the grant is to.
    subject: String,
    id: RowId,
}

async fn owned(dsn: &str) -> Owned {
    let g = agent(dsn).await;
    let (owner, subject) = (person(dsn).await, person(dsn).await);
    let store = g.engine.clone();
    for p in [&g, &owner, &subject] {
        put(&store, &p.record, "a key record").await;
    }
    let d = owner_binding(
        &owner.pen,
        &g.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        500,
    )
    .expect("binding");
    let by_owner = sign(&owner, &d).await;
    let by_agent = sign(&g, &further_voice(&by_owner, &g.pen).expect("voice")).await;
    put(&store, &by_owner, "the owner's binding").await;
    let binding = put(&store, &by_agent, "the agent's voice").await;
    let target = grant(&g, &subject.pen.iss, &binding).await;
    let id = put(&store, &target, "the agent's grant").await;
    Owned {
        store,
        owner,
        binding,
        target,
        subject: subject.pen.iss,
        id,
    }
}

/// The owner of an agent withdraws the agent's row, its head the binding the
/// row names: it counts; with a past that is not held the answer waits.
async fn an_agents_owner(dsn: &str) {
    for gap in [false, true] {
        let w = owned(dsn).await;
        let st = withdraw(
            (&w.owner, &w.owner.pen),
            (&w.target, &w.subject),
            &w.binding.0,
            gap,
        )
        .await;
        let got = answer(&w.store, &w.id, &st, "the owner withdraws").await;
        if gap {
            assert!(waits(&got), "it waits on the missing row: {got:?}");
        } else {
            assert!(matches!(got, Ok(Some(_))), "it counts: {got:?}");
        }
        // The reading that deletes gives the same answer, and at a node that is
        // neither the agent nor the owner the cut is made.
        let dir = w.store.federation_directory();
        let cuts = admitted_withdrawal(dir.as_ref(), &w.id).await;
        let at = chrono::Utc::now();
        let cut = match w.store.backend() {
            BackendDispatch::Sqlite(b) => cut_if_withdrawn(b.as_ref(), &w.id, "n", at).await,
            #[cfg(feature = "ceg")]
            BackendDispatch::Ceg(b) => cut_if_withdrawn(b.as_ref(), &w.id, "n", at).await,
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => cut_if_withdrawn(b.as_ref(), &w.id, "n", at).await,
        }
        .expect("the cut is read");
        println!("gap {gap}: {cut:?}");
        if gap {
            assert_eq!(cut, Cut::Waits(vec![RowId(UNHELD)]), "the cut waits");
        } else {
            assert!(cuts.expect("read").is_some(), "it deletes");
            assert_ne!(cut, Cut::NotWithdrawn, "the cut is made");
        }
    }
}

/// A person who does not own the agent makes nothing wait, whatever head the
/// withdrawal names: one that is not held, one the agent's row does not stand
/// on, or the agent's own binding.
async fn a_stranger_holds_up_no_agents_row(dsn: &str) {
    for case in ["not held", "the stranger's own record", "the binding"] {
        let w = owned(dsn).await;
        let x = person(dsn).await;
        let own = put(&w.store, &x.record, "the stranger's record").await;
        let head = match case {
            "not held" => UNHELD,
            "the binding" => w.binding.0,
            _ => own.0,
        };
        let st = withdraw((&x, &x.pen), (&w.target, &w.subject), &head, true).await;
        let got = answer(&w.store, &w.id, &st, "a stranger withdraws").await;
        assert!(
            matches!(got, Ok(None)),
            "head {case}: the row stands and nothing waits: {got:?}"
        );
    }
}

/// The owner's second device ends a binding the first one made: what the owner
/// reading of the node answers, its owner and its live bindings, is printed.
/// The expected answer, no owner and no live binding, comes with the next
/// kernel release.
async fn the_owners_second_device(dsn: &str) {
    let n = typed(dsn, "node").await;
    let store = n.engine.clone();
    put(&store, &n.record, "the node's record").await;
    let (owner, dev, occ) = with_device(&store, dsn).await;
    let d = owner_binding(
        &owner.pen,
        &n.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        3_000,
    )
    .expect("binding");
    let by_owner = sign(&owner, &d).await;
    let by_node = sign(&n, &further_voice(&by_owner, &n.pen).expect("voice")).await;
    put(&store, &by_owner, "the owner's binding").await;
    let binding = put(&store, &by_node, "the node's voice").await;
    let dir = store.federation_directory();
    let before = owner_of(
        dir.as_ref(),
        &n.pen.iss,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("read");
    assert_eq!(before.owner.as_ref(), Some(&owner.pen.iss), "owned before");
    assert_eq!(before.live, vec![binding], "one live binding");
    let d = claim_withdraw(&as_person(&owner, &dev), &by_owner, Some(&occ.0), 4_000)
        .expect("withdraw draft");
    put(&store, &sign(&dev, &d).await, "the second device ends it").await;
    let after = owner_of(
        dir.as_ref(),
        &n.pen.iss,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await;
    println!("after the second device ended it: {after:?}");
}

both!(
    sqlite_a_subjects_other_device_can_make_the_answer_wait,
    postgres_a_subjects_other_device_can_make_the_answer_wait,
    a_subjects_other_device
);
both!(
    sqlite_an_agents_owner_can_make_the_answer_wait,
    postgres_an_agents_owner_can_make_the_answer_wait,
    an_agents_owner
);
both!(
    sqlite_a_stranger_holds_up_no_agents_row,
    postgres_a_stranger_holds_up_no_agents_row,
    a_stranger_holds_up_no_agents_row
);
both!(
    sqlite_an_owners_second_device_ends_a_binding,
    postgres_an_owners_second_device_ends_a_binding,
    the_owners_second_device
);
