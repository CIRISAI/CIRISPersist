//! Removing a contact (CC 2.6.8, CC 2.4.1.1; CIRISServer#956), over four
//! stores: the remover's two nodes (N1, N2), the contact's node (NC) and a
//! stranger's node (NT).
//!
//! A contact is a live owner binding addressed to it, so any end of that
//! binding ends the contact. The two ends, and who is told of each:
//!
//! - **the withdrawal** of the binding carries the binding's `for_key_id`
//!   (CC 2.4.1.1: "The withdrawal reaches the row's audience, the named party
//!   among them"), so the person's other nodes and the contact's node receive
//!   it and a stranger's node refuses it;
//! - **the owner's revocation** under the binding is a key revocation, placed
//!   where the node key's record is placed (CC 3.1.3), whatever scope word it
//!   states. A node key's record is a commons row, so every node may receive
//!   the revocation, a stranger's included.
//!
//! Either end may be signed by a device on the person's list. A device that
//! has not seen an end still signs what it owes, and that binding stands
//! until the device withdraws it. Both backends.

#![cfg(feature = "sqlite")]
#![allow(clippy::too_many_lines)]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::audience::{may_receive, owned_nodes, MayReceive};
use ciris_persist::ask::occurrence_plan::{plan_occurrences, OwedScope, PlannedDraft};
use ciris_persist::ask::owed::{OwedAct, OwedReading};
use ciris_persist::ask::person::{contacts_of, person_rows, ContactEnd, EndedBy};
use ciris_persist::ask::produce::{
    claim_withdraw, consent_grant, further_voice, key_record, occurrence, owner_binding_for,
    revoke_owner_binding, Addressed, BindingScope, ClaimScope, Eviction, GrantPlacement, KeyRecord,
    KeyRevocation, Occurrence, OccurrenceKind, Pen, ReplicationGrant,
};
use ciris_persist::ask::seats::key_ends_of;
use ciris_persist::federation::edition2::emit::{
    draft_row, family_of_statement, key_record_draft, with_member, without_member, Draft,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ed25519_dalek::SigningKey;
use std::sync::Arc;

fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

/// One key with an engine of its own and its self-issued record. A node's
/// engine is that node's store; a person's or a device's only signs.
struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
    key: ciris_crypto::composite::CompositePublicKey,
}

async fn person(dsn: &str, ty: &str) -> Person {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "removal").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("removal-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("removal".into()),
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

fn row(st: &[u8]) -> RowId {
    RowId::of_statement(st).expect("row id")
}

async fn sign(by: &Person, d: &Draft) -> Vec<u8> {
    by.engine.sign_draft(d).await.expect("signs")
}

/// `store`'s door takes `st`.
async fn keep(store: &Engine, st: &[u8]) -> RowId {
    store
        .put_edition2_statement(st, None)
        .await
        .unwrap_or_else(|e| panic!("kept: {e:?}"));
    row(st)
}

/// What `store`'s door answers for `st`.
async fn offered(store: &Engine, st: &[u8]) -> Result<(), String> {
    store
        .put_edition2_statement(st, None)
        .await
        .map(|_| ())
        .map_err(|e| format!("{e:?}"))
}

/// The statements of `r` that `store` holds.
async fn held(store: &Engine, r: &RowId) -> usize {
    store
        .federation_directory()
        .edition2_voices(r)
        .await
        .expect("voices")
        .len()
}

/// A member of a draft's payload, as text.
fn text(d: &Draft, member: &str) -> Option<String> {
    let p = cde::decode(&d.payload).expect("payload cbor");
    p.get_text(member)
        .and_then(Value::as_text)
        .map(str::to_owned)
}

/// `d` without one payload member, under the same protected header: the
/// statement a producer that did not write the member drafted.
fn without_payload_member(d: &Draft, member: &str) -> Draft {
    let payload = cde::decode(&d.payload).expect("payload cbor");
    let payload = cde::encode(&without_member(payload, member).expect("a payload map"));
    Draft {
        protected: d.protected.clone(),
        sig_structure: ciris_verify_core::edition2::sig_structure(&d.protected, &payload),
        payload,
    }
}

/// The producer's payload check refused to sign, naming `member`.
fn is_not_signed(r: &Result<(), String>, member: &str) -> bool {
    r.as_ref()
        .is_err_and(|m| m.contains("Rejected") && m.contains(member))
}

/// An owner binding in both voices: the owner's statement, the node's voice
/// over it, and the row.
struct Bound {
    owner: Vec<u8>,
    node: Vec<u8>,
    row: RowId,
}

/// `pen`'s binding of `node`, signed by `by` (the person's own key, or a
/// device of the person with `pen.iss` the person): addressed to `to`, or
/// with `None` the node's claim at `federation`.
async fn bound(by: &Person, pen: &Pen, node: &Person, to: Option<&str>, at: u64) -> Bound {
    let scopes = ["infra:serve".to_owned()];
    let draft = match to {
        Some(contact) => owner_binding_for(
            pen,
            &node.pen.iss,
            &scopes,
            &BindingScope::SelfScope,
            Some(&Addressed {
                contact,
                contact_code: None,
            }),
            at,
        ),
        None => owner_binding_for(
            pen,
            &node.pen.iss,
            &scopes,
            &BindingScope::Federation,
            None,
            at,
        ),
    }
    .expect("binding draft");
    let owner = sign(by, &draft).await;
    let voice = sign(node, &further_voice(&owner, &node.pen).expect("voice")).await;
    let row = row(&owner);
    Bound {
        owner,
        node: voice,
        row,
    }
}

async fn keep_bound(stores: &[&Engine], b: &Bound) {
    for s in stores {
        keep(s, &b.owner).await;
        keep(s, &b.node).await;
    }
}

/// The live bindings of `p`'s nodes addressed to `c`, as `store` reads them:
/// `(node, binding)`, sorted.
async fn contact_bindings(store: &Engine, p: &Person, c: &Person) -> Vec<(String, RowId)> {
    let dir = store.federation_directory();
    let mut v: Vec<(String, RowId)> = contacts_of(dir.as_ref(), &p.pen.iss)
        .await
        .expect("contacts")
        .into_iter()
        .filter(|k| k.contact == c.pen.iss)
        .map(|k| (k.node, k.binding))
        .collect();
    v.sort();
    v
}

/// `may_show_address(me, peer)` as `store` answers it.
async fn shown(store: &Engine, me: &Person, peer: &Person) -> MayReceive {
    store
        .may_show_address(&me.pen.iss, &peer.pen.iss)
        .await
        .expect("address read")
}

/// Whether `peer` may receive `r`, asked at `store`.
async fn receives(store: &Engine, r: &RowId, peer: &Person) -> MayReceive {
    let dir = store.federation_directory();
    may_receive(dir.as_ref(), r, &peer.pen.iss)
        .await
        .expect("audience read")
}

/// The rows `store` lists about `p` for `peer`.
async fn listed(store: &Engine, p: &Person, peer: &Person) -> Vec<RowId> {
    let dir = store.federation_directory();
    person_rows(dir.as_ref(), &p.pen.iss, &peer.pen.iss, 256, None)
        .await
        .expect("person rows")
        .rows
        .iter()
        .map(|r| r.row)
        .collect()
}

/// The addressed bindings an owed reading names: `(node, contact)`, sorted.
fn duties(r: &OwedReading) -> Vec<(String, String)> {
    let mut d: Vec<(String, String)> = r
        .owed
        .iter()
        .filter_map(|o| match &o.act {
            OwedAct::AddressedBinding { node, contact, .. } => {
                Some((node.clone(), contact.clone()))
            }
            _ => None,
        })
        .collect();
    d.sort();
    d
}

async fn owed(store: &Engine, p: &Person, accepted: &[(String, u64)]) -> OwedReading {
    store
        .owed_by(&p.pen.iss, &[], accepted)
        .await
        .expect("owed read")
}

/// The ends `store` lists for `p`, none waited on and none failed.
async fn ends_of(store: &Engine, p: &Person) -> Vec<ContactEnd> {
    let e = store.contact_ends(&p.pen.iss).await.expect("ends read");
    assert!(e.waiting.is_empty(), "nothing is waited on: {e:?}");
    assert!(e.failed.is_empty(), "nothing failed: {e:?}");
    e.ends
}

fn is_not_recipient(r: &Result<(), String>) -> bool {
    r.as_ref()
        .is_err_and(|m| m.contains("federation_addressed_not_recipient"))
}

/// P (nodes N1 and N2), its further device D, the contact C (node NC) and a
/// stranger T (node NT). Every store holds every record and every node's
/// claim (its owner's binding at `federation`). P accepted C on N1 (`b1`) and
/// C accepted P: each of those two bindings is held by its signer's nodes and
/// by the node of the contact it is addressed to.
struct Net {
    p: Person,
    d: Person,
    c: Person,
    t: Person,
    n1: Person,
    n2: Person,
    nc: Person,
    nt: Person,
    b1: Bound,
}

async fn net(dsns: [&str; 4]) -> Net {
    let mem = "sqlite::memory:";
    let p = person(mem, "user").await;
    let d = person(mem, "user").await;
    let c = person(mem, "user").await;
    let t = person(mem, "user").await;
    let n1 = person(dsns[0], "node").await;
    let n2 = person(dsns[1], "node").await;
    let nc = person(dsns[2], "node").await;
    let nt = person(dsns[3], "node").await;
    let all = [&n1.engine, &n2.engine, &nc.engine, &nt.engine];
    for s in all {
        for x in [&p, &c, &t, &n1, &n2, &nc, &nt] {
            keep(s, &x.record).await;
        }
    }
    for (owner, node, at) in [
        (&p, &n1, 500),
        (&p, &n2, 600),
        (&c, &nc, 500),
        (&t, &nt, 500),
    ] {
        let claim = bound(owner, &owner.pen, node, None, at).await;
        keep_bound(&all, &claim).await;
    }
    let b1 = bound(&p, &p.pen, &n1, Some(&c.pen.iss), 2_000).await;
    keep_bound(&[&n1.engine, &n2.engine, &nc.engine], &b1).await;
    let bc = bound(&c, &c.pen, &nc, Some(&p.pen.iss), 2_100).await;
    keep_bound(&[&nc.engine, &n1.engine, &n2.engine], &bc).await;
    Net {
        p,
        d,
        c,
        t,
        n1,
        n2,
        nc,
        nt,
        b1,
    }
}

/// CC 2.6.8: "The withdrawal carries the binding's for_key_id, since a
/// withdrawal reaches its target's audience (CC 2.4.1.1), so the contact's
/// node stops reading the binding as live."
///
/// Both of P's nodes hold a binding addressed to C. P removes C at N1 by
/// withdrawing each. At N1 the contact is gone, N1's address is no longer
/// shown to C's node, nothing is owed for the acceptance the end follows, and
/// both ends are listed. Each end may be received by P's other node, by C and
/// by C's node, and by no stranger; C's node and P's other node take it and
/// read no live binding; the stranger's node refuses it and keeps nothing.
async fn a_withdrawal_reaches_the_contact_and_no_other_node(dsns: [&str; 4]) {
    let w = net(dsns).await;
    let (a, a2, b, t) = (&w.n1.engine, &w.n2.engine, &w.nc.engine, &w.nt.engine);
    let (p, c) = (w.p.pen.iss.clone(), w.c.pen.iss.clone());
    let b2 = bound(&w.p, &w.p.pen, &w.n2, Some(&c), 2_600).await;
    keep_bound(&[a, a2, b], &b2).await;
    let mut both = vec![
        (w.n1.pen.iss.clone(), w.b1.row),
        (w.n2.pen.iss.clone(), b2.row),
    ];
    both.sort();
    for (at, s) in [("N1", a), ("N2", a2), ("the contact's node", b)] {
        assert_eq!(
            contact_bindings(s, &w.p, &w.c).await,
            both,
            "before the removal, at {at}"
        );
    }
    for (at, s, me) in [("N1", a, &w.n1), ("N2", a2, &w.n2)] {
        let r = shown(s, me, &w.nc).await;
        assert!(matches!(r, MayReceive::Yes), "before, at {at}: {r:?}");
    }
    let accepted = vec![(c.clone(), 1_000u64)];
    let r = owed(a, &w.p, &accepted).await;
    assert!(duties(&r).is_empty(), "both nodes are bound: {r:?}");
    assert!(
        ends_of(a, &w.p).await.is_empty(),
        "a live contact has no end"
    );

    // The removal: each live binding addressed to C is withdrawn by P.
    let mut ends: Vec<(Vec<u8>, RowId, String, RowId, u64)> = Vec::new();
    for (i, (node, binding)) in both.iter().enumerate() {
        let st = if *binding == w.b1.row {
            &w.b1.owner
        } else {
            &b2.owner
        };
        let at = 4_000 + i as u64;
        let draft = claim_withdraw(&w.p.pen, st, None, at).expect("withdrawal draft");
        assert_eq!(
            text(&draft, "for_key_id").as_deref(),
            Some(c.as_str()),
            "the withdrawal carries the binding's addressee"
        );
        assert_eq!(text(&draft, "cohort_scope").as_deref(), Some("self"));
        let signed = sign(&w.p, &draft).await;
        let id = keep(a, &signed).await;
        ends.push((signed, id, node.clone(), *binding, at));
    }

    // At N1.
    assert!(
        contact_bindings(a, &w.p, &w.c).await.is_empty(),
        "the contact is ended at N1"
    );
    let r = shown(a, &w.n1, &w.nc).await;
    assert!(
        matches!(r, MayReceive::No),
        "N1's address is not shown: {r:?}"
    );
    let r = owed(a, &w.p, &accepted).await;
    assert!(
        duties(&r).is_empty(),
        "an ended contact owes nothing: {r:?}"
    );
    for (_, _, _, binding, _) in &ends {
        assert!(
            !r.waiting.contains(binding),
            "an ended binding is not waited on: {r:?}"
        );
    }
    let mut want: Vec<ContactEnd> = ends
        .iter()
        .map(|(_, id, node, binding, at)| ContactEnd {
            contact: c.clone(),
            node: node.clone(),
            binding: *binding,
            ended_by: *id,
            how: EndedBy::Withdrawal,
            at_ms: *at,
        })
        .collect();
    want.sort_by(|x, y| (&x.node, &x.binding).cmp(&(&y.node, &y.binding)));
    assert_eq!(ends_of(a, &w.p).await, want, "both ends are listed");
    let latest = a.contact_ends(&p).await.expect("ends").latest();
    assert_eq!(latest.get(&c), Some(&4_001), "the latest end: {latest:?}");
    // Accepted again after the ends: a fresh contact, owed on both nodes.
    let r = owed(a, &w.p, &[(c.clone(), 5_000)]).await;
    let mut fresh_duties = vec![
        (w.n1.pen.iss.clone(), c.clone()),
        (w.n2.pen.iss.clone(), c.clone()),
    ];
    fresh_duties.sort();
    assert_eq!(duties(&r), fresh_duties, "accepted again: {r:?}");

    // Who is told.
    let to_contact = listed(a, &w.p, &w.nc).await;
    let to_stranger = listed(a, &w.p, &w.nt).await;
    for (_, id, _, _, _) in &ends {
        for (who, peer) in [
            ("P's other node", &w.n2),
            ("the contact", &w.c),
            ("the contact's node", &w.nc),
        ] {
            let r = receives(a, id, peer).await;
            assert!(matches!(r, MayReceive::Yes), "{who} receives it: {r:?}");
        }
        for (who, peer) in [("a stranger", &w.t), ("a stranger's node", &w.nt)] {
            let r = receives(a, id, peer).await;
            assert!(matches!(r, MayReceive::No), "{who} does not: {r:?}");
        }
        assert!(
            to_contact.contains(id),
            "the end is listed for the contact's node"
        );
        assert!(!to_stranger.contains(id), "and not for a stranger's node");
    }

    // The contact's node and P's other node take each end.
    for (signed, _, _, _, _) in &ends {
        keep(b, signed).await;
        keep(a2, signed).await;
    }
    assert!(
        contact_bindings(b, &w.p, &w.c).await.is_empty(),
        "the contact's node reads no live binding addressed to it"
    );
    assert!(
        contact_bindings(a2, &w.p, &w.c).await.is_empty(),
        "nor does P's other node"
    );
    let r = shown(a2, &w.n2, &w.nc).await;
    assert!(
        matches!(r, MayReceive::No),
        "N2's address is not shown: {r:?}"
    );
    assert_eq!(ends_of(a2, &w.p).await, want, "N2 lists the same ends");

    // A stranger's node refuses each and keeps nothing.
    for (signed, id, _, _, _) in &ends {
        let r = offered(t, signed).await;
        assert!(is_not_recipient(&r), "a stranger's node refuses it: {r:?}");
        assert_eq!(held(t, id).await, 0, "and keeps nothing");
    }
}

/// CC 2.4.1.1: "Its owner revokes it under the owner-binding (CC 3.2), and
/// that ends the owner-binding's standing"; "Only the key's own revocation
/// ends its liveness, and only it carries `revoked_after`". CC 3.1.3: "A
/// revocation is placed where the record of the key it revokes is placed."
///
/// The owner's revocation is a key revocation of the node's key, and a node
/// key's record is a commons row. So whatever scope word the revocation
/// states, `self` or `federation`, every node may receive it: the person's
/// other node, the contact, the contact's node and a stranger's node. Each
/// node's door takes it, and a node that holds the binding it names reads
/// that binding as ended. The node's key is not ended: the node is still the
/// person's, and a later binding it voices stands. A `revoked_after` is
/// refused by the producer.
async fn an_owners_revocation_is_placed_as_a_key_row(dsns: [&str; 4]) {
    let w = net(dsns).await;
    let (a, a2, b, t) = (&w.n1.engine, &w.n2.engine, &w.nc.engine, &w.nt.engine);
    let (p, c) = (w.p.pen.iss.clone(), w.c.pen.iss.clone());
    let revocation = |placement: GrantPlacement<'static>, binding: RowId, at: u64| {
        revoke_owner_binding(
            &w.p.pen,
            &KeyRevocation {
                revoked_key: &w.n1.pen.iss,
                revoked_after_ms: None,
                placement,
                cites: &[],
                trusted_through: &[],
                asserted_at_ms: at,
            },
            &binding.0,
        )
        .expect("the owner's revocation drafts")
    };
    let refused = revoke_owner_binding(
        &w.p.pen,
        &KeyRevocation {
            revoked_key: &w.n1.pen.iss,
            revoked_after_ms: Some(4_000),
            placement: GrantPlacement::SelfScope,
            cites: &[],
            trusted_through: &[],
            asserted_at_ms: 4_000,
        },
        &w.b1.row.0,
    );
    assert!(
        refused
            .as_ref()
            .is_err_and(|e| format!("{e:?}").contains("revoked_after")),
        "an owner's revocation carries no `revoked_after`: {:?}",
        refused.map(|_| ())
    );

    // v63.9.0 -- none is drafted at `self` any more, where it would tell everybody
    // whose node this is. An earlier version did, under the binding addressed to C.
    let refused = revoke_owner_binding(
        &w.p.pen,
        &KeyRevocation {
            revoked_key: &w.n1.pen.iss,
            revoked_after_ms: None,
            placement: GrantPlacement::SelfScope,
            cites: &[],
            trusted_through: &[],
            asserted_at_ms: 4_000,
        },
        &w.b1.row.0,
    );
    assert!(
        refused
            .as_ref()
            .is_err_and(|e| format!("{e:?}").contains("claim_withdraw")),
        "the caller is told what ends such a binding: {:?}",
        refused.map(|_| ())
    );
    let at_self = revocation(GrantPlacement::Federation, w.b1.row, 4_000);
    let at_self = cde::decode(&at_self.payload).expect("payload");
    let at_self = with_member(at_self, "cohort_scope", Value::Text("self".into()));
    let at_self = draft_row(
        &w.p.pen.kid,
        &w.p.pen.iss,
        &w.n1.pen.iss,
        "scores",
        "key:revocation",
        &at_self.expect("map"),
    )
    .expect("as an earlier version drafted it");
    assert_eq!(text(&at_self, "cohort_scope").as_deref(), Some("self"));
    assert_eq!(
        text(&at_self, "for_key_id"),
        None,
        "a key revocation names no addressee"
    );
    let at_self = sign(&w.p, &at_self).await;
    let r_self = keep(a, &at_self).await;
    assert!(
        contact_bindings(a, &w.p, &w.c).await.is_empty(),
        "the binding is ended at N1"
    );
    let dir = a.federation_directory();
    let key_ends = key_ends_of(dir.as_ref(), &w.n1.pen.iss)
        .await
        .expect("key ends");
    assert!(
        key_ends.is_empty(),
        "the node's key is not ended: {key_ends:?}"
    );
    let nodes: Vec<String> = owned_nodes(dir.as_ref(), &p)
        .await
        .expect("owned nodes")
        .into_iter()
        .map(|n| n.node)
        .collect();
    assert!(
        nodes.contains(&w.n1.pen.iss),
        "N1 is still P's, by its claim: {nodes:?}"
    );
    assert_eq!(
        ends_of(a, &w.p).await,
        vec![ContactEnd {
            contact: c.clone(),
            node: w.n1.pen.iss.clone(),
            binding: w.b1.row,
            ended_by: r_self,
            how: EndedBy::Revocation,
            at_ms: 4_000,
        }],
        "the end is listed"
    );
    // The end is the person's: nothing is owed for the acceptance it follows,
    // on N2 either, which never held a binding addressed to C. Accepted again
    // after it, both nodes owe one.
    let r = owed(a, &w.p, &[(c.clone(), 1_000)]).await;
    assert!(
        duties(&r).is_empty(),
        "an ended contact owes nothing: {r:?}"
    );
    let r = owed(a, &w.p, &[(c.clone(), 4_500)]).await;
    let mut fresh_duties = vec![
        (w.n1.pen.iss.clone(), c.clone()),
        (w.n2.pen.iss.clone(), c.clone()),
    ];
    fresh_duties.sort();
    assert_eq!(duties(&r), fresh_duties, "accepted again: {r:?}");
    let everyone = [
        ("P's other node", &w.n2),
        ("the contact", &w.c),
        ("the contact's node", &w.nc),
        ("a stranger", &w.t),
        ("a stranger's node", &w.nt),
    ];
    for (who, peer) in everyone {
        let r = receives(a, &r_self, peer).await;
        assert!(
            matches!(r, MayReceive::Yes),
            "stated at `self`, {who} receives it: {r:?}"
        );
    }
    // Every node's door takes it. The contact's node holds the binding it
    // names and reads it as ended; a stranger's node holds the revocation.
    for s in [a2, b, t] {
        keep(s, &at_self).await;
    }
    for (at, s) in [("N2", a2), ("the contact's node", b)] {
        assert!(
            contact_bindings(s, &w.p, &w.c).await.is_empty(),
            "the binding is ended at {at}"
        );
    }
    assert_eq!(held(t, &r_self).await, 1, "a stranger's node holds it");

    // N1's key is live: a later binding it voices stands.
    let again = bound(&w.p, &w.p.pen, &w.n1, Some(&c), 5_000).await;
    keep_bound(&[a, a2, b], &again).await;
    for (at, s) in [("N1", a), ("N2", a2), ("the contact's node", b)] {
        assert_eq!(
            contact_bindings(s, &w.p, &w.c).await,
            vec![(w.n1.pen.iss.clone(), again.row)],
            "a binding made after the revocation stands at {at}"
        );
    }

    // At `federation`, under the later binding: the same audience.
    let at_fed = sign(
        &w.p,
        &revocation(GrantPlacement::Federation, again.row, 6_000),
    )
    .await;
    let r_fed = keep(a, &at_fed).await;
    for (who, peer) in everyone {
        let r = receives(a, &r_fed, peer).await;
        assert!(
            matches!(r, MayReceive::Yes),
            "stated at `federation`, {who} receives it: {r:?}"
        );
    }
    for s in [a2, b, t] {
        keep(s, &at_fed).await;
    }
    for (at, s) in [("N1", a), ("N2", a2), ("the contact's node", b)] {
        assert!(
            contact_bindings(s, &w.p, &w.c).await.is_empty(),
            "the later binding is ended at {at}"
        );
    }
    assert_eq!(held(t, &r_fed).await, 1, "a stranger's node holds it");
    let key_ends = key_ends_of(dir.as_ref(), &w.n1.pen.iss)
        .await
        .expect("key ends");
    assert!(
        key_ends.is_empty(),
        "two owner's revocations later the node's key is not ended: {key_ends:?}"
    );
    let latest = a.contact_ends(&p).await.expect("ends").latest();
    assert_eq!(latest.get(&c), Some(&6_000), "{latest:?}");
}

/// CC 2.4.1.1: a composer states the common members and names its target;
/// CC 2.6.8: "The withdrawal carries the binding's `for_key_id`". So the one
/// member of its target's family a withdrawal carries is the addressee of an
/// addressed row, beside `cohort_scope: self` (CC 2.1), and only on a family
/// whose rows may be addressed.
///
/// What this crate signs, each one change from the withdrawal the producer
/// drafts for the binding addressed to C:
///
/// - an addressee that is no key reference is not signed;
/// - an addressee beside a scope other than `self` is not signed;
/// - another member of the binding's family (`contact_code`) is not signed;
/// - an addressee on the withdrawal of a row whose family is never addressed
///   (a key record) is not signed.
///
/// What the producer copies: nothing onto the withdrawal of a row that names
/// no contact, and nothing onto the withdrawal of an owner's replication
/// grant.
///
/// At the door: a withdrawal WITHOUT the addressee, as a producer before
/// this release drafted it, is taken and is the signer's own, so the contact
/// and the contact's node may not receive it and the contact's node goes on
/// reading the binding as live. The withdrawal with the addressee is taken
/// at the signer's node and at the contact's, and ends the binding at both.
async fn a_withdrawal_states_the_addressee_and_no_other_family_member(dsns: [&str; 4]) {
    let w = net(dsns).await;
    let (a, b) = (&w.n1.engine, &w.nc.engine);
    let c = w.c.pen.iss.clone();
    let good = claim_withdraw(&w.p.pen, &w.b1.owner, None, 4_000).expect("withdrawal draft");
    assert_eq!(text(&good, "for_key_id").as_deref(), Some(c.as_str()));

    let t = |s: &str| Value::Text(s.to_owned());
    // The same header members the producer wrote, over a changed payload.
    let (binding_family, _) = family_of_statement(&w.b1.owner).expect("the binding's family");
    let signs = |family: &str, sub: &str, payload: &Value| {
        draft_row(
            &w.p.pen.kid,
            &w.p.pen.iss,
            sub,
            "withdraws",
            family,
            payload,
        )
        .map(|_| ())
        .map_err(|e| format!("{e:?}"))
    };
    let payload = cde::decode(&good.payload).expect("payload cbor");
    assert_eq!(
        signs(&binding_family, &w.n1.pen.iss, &payload),
        Ok(()),
        "the producer's own payload is signed"
    );
    let changed = |member: &str, v: Value| with_member(payload.clone(), member, v).expect("map");
    for (what, payload, member) in [
        (
            "an addressee that is not text",
            changed("for_key_id", Value::Uint(7)),
            "for_key_id",
        ),
        (
            "an addressee that is no key reference",
            changed("for_key_id", t("the contact")),
            "for_key_id",
        ),
        (
            "an addressee beside a scope other than self",
            changed("cohort_scope", t("federation")),
            "for_key_id",
        ),
        (
            "another member of the binding's family",
            changed("contact_code", t("CIRIS-V4-CODE")),
            "contact_code",
        ),
    ] {
        let r = signs(&binding_family, &w.n1.pen.iss, &payload);
        assert!(is_not_signed(&r, member), "{what}: {r:?}");
    }

    // A family that is never addressed: a key record. Its withdrawal carries
    // no addressee from the producer, and one that states it is not signed.
    let of_record =
        claim_withdraw(&w.p.pen, &w.p.record, None, 4_100).expect("a withdrawal of a key record");
    assert_eq!(
        text(&of_record, "for_key_id"),
        None,
        "the producer copies no addressee onto a withdrawal of another family"
    );
    let (record_family, _) = family_of_statement(&w.p.record).expect("the record's family");
    let named = cde::decode(&of_record.payload).expect("payload cbor");
    let named = with_member(named, "for_key_id", t(&c)).expect("map");
    let named = with_member(named, "cohort_scope", t("self")).expect("map");
    let r = signs(&record_family, &w.p.pen.iss, &named);
    assert!(
        is_not_signed(&r, "for_key_id"),
        "an addressee on a family that is never addressed: {r:?}"
    );

    // What the producer copies on other rows. The node's claim at
    // `federation` names no contact, and neither does its withdrawal. An
    // owner's replication grant names its own node in `for_key_id` and is no
    // addressed row: its withdrawal names the peer as `sub`, as the grant
    // does, and carries no `for_key_id`.
    let claim = bound(&w.p, &w.p.pen, &w.n1, None, 700).await;
    let of_claim = claim_withdraw(&w.p.pen, &claim.owner, None, 4_200).expect("withdrawal draft");
    assert_eq!(text(&of_claim, "for_key_id"), None);
    assert_eq!(
        text(&of_claim, "cohort_scope").as_deref(),
        Some("federation")
    );
    let grant = consent_grant(
        &w.p.pen,
        &ReplicationGrant {
            peer: &w.nc.pen.iss,
            classes: &["trace:"],
            for_key: Some(&w.n1.pen.iss),
            valid_until_ms: None,
            scope: ClaimScope::SelfCollective,
            cites: &[],
            cohorts: None,
            asserted_at_ms: 3_000,
            replaces: None,
        },
    )
    .expect("an owner's grant for its node");
    assert_eq!(
        text(&grant, "for_key_id").as_deref(),
        Some(w.n1.pen.iss.as_str())
    );
    let grant = sign(&w.p, &grant).await;
    let of_grant = claim_withdraw(&w.p.pen, &grant, None, 4_300).expect("withdrawal draft");
    assert_eq!(
        text(&of_grant, "for_key_id"),
        None,
        "a replication grant is not an addressed row"
    );

    // Without the addressee: taken, and placed at the signer's self alone.
    let bare = without_payload_member(&good, "for_key_id");
    let bare_st = sign(&w.p, &bare).await;
    let bare_row = keep(a, &bare_st).await;
    assert!(
        contact_bindings(a, &w.p, &w.c).await.is_empty(),
        "it ends the binding where it is held"
    );
    let r = receives(a, &bare_row, &w.n2).await;
    assert!(
        matches!(r, MayReceive::Yes),
        "P's other node receives it: {r:?}"
    );
    for (who, peer) in [("the contact", &w.c), ("the contact's node", &w.nc)] {
        let r = receives(a, &bare_row, peer).await;
        assert!(
            matches!(r, MayReceive::No),
            "without the addressee {who} does not receive it: {r:?}"
        );
    }
    assert_eq!(
        contact_bindings(b, &w.p, &w.c).await,
        vec![(w.n1.pen.iss.clone(), w.b1.row)],
        "so the contact's node goes on reading the binding as live"
    );

    // The producer's draft: taken at the signer's node and at the contact's.
    // The bare withdrawal already ended the binding at N1; this one is what
    // the contact's node is owed.
    let st = sign(&w.p, &good).await;
    let good_row = keep(a, &st).await;
    for (who, peer) in [("the contact", &w.c), ("the contact's node", &w.nc)] {
        let r = receives(a, &good_row, peer).await;
        assert!(matches!(r, MayReceive::Yes), "{who} receives it: {r:?}");
    }
    keep(b, &st).await;
    assert!(
        contact_bindings(b, &w.p, &w.c).await.is_empty(),
        "the contact's node reads the binding as ended"
    );
}

/// The device D's key record, issued by P, and D's place on P's device list
/// (an occurrence at `self`): the statements, and the list row.
async fn device_rows(w: &Net) -> (Vec<Vec<u8>>, RowId, RowId) {
    let rec = key_record(&KeyRecord {
        key: &w.d.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&w.p.pen.iss),
    })
    .expect("device record draft");
    let record = sign(&w.d, &rec).await;
    let head = row(&w.p.record);
    let cites = [row(&record).0];
    let occ = occurrence(&w.p.pen, &device_template(w, &head.0, &cites, 2_200))
        .expect("occurrence draft");
    let by_p = sign(&w.p, &occ).await;
    let by_d = sign(&w.d, &further_voice(&by_p, &w.d.pen).expect("voice")).await;
    let list_row = row(&by_p);
    let record_row = row(&record);
    (vec![record, by_p, by_d], record_row, list_row)
}

fn device_template<'a>(
    w: &'a Net,
    head: &'a [u8; 32],
    cites: &'a [[u8; 32]],
    at: u64,
) -> Occurrence<'a> {
    Occurrence {
        kind: OccurrenceKind::DeviceUnderPerson {
            bound_key_types: &["user"],
        },
        identity_key_id: &w.p.pen.iss,
        occurrence_key_id: &w.d.pen.iss,
        device_class: "phone",
        asserted_at_ms: at,
        valid_until_ms: None,
        hardware_attestation: None,
        encryption_pubkeys: None,
        transport: None,
        dial_hints: &[],
        head,
        further_heads: &[],
        cites,
        room_binding_xwing_pubkey: None,
        for_key_id: None,
        at: BindingScope::SelfScope,
    }
}

/// An end signed by a device on the person's list (`kid` the device, `iss`
/// the person) is the person's end, in either form, as a binding signed that
/// way is the person's binding.
///
/// D is on P's list, and its occurrence addressed to C (the planner's row) is
/// held. D withdraws P's binding of N1: the contact is ended at N1 and at the
/// contact's node, and the end is listed as a withdrawal. P accepts C again;
/// D revokes that binding: ended, and listed as a revocation. With no live
/// binding addressed to C the planner owes the withdrawal of D's addressed
/// occurrence; drafted over the person's record, the door takes it at N1 and
/// at the contact's node, a stranger's node refuses it, and nothing more is
/// planned for C.
async fn a_listed_devices_end_is_the_persons(dsns: [&str; 4]) {
    let w = net(dsns).await;
    let (a, a2, b, t) = (&w.n1.engine, &w.n2.engine, &w.nc.engine, &w.nt.engine);
    let (p, c) = (w.p.pen.iss.clone(), w.c.pen.iss.clone());
    let (list, record_row, _list_row) = device_rows(&w).await;
    for s in [a, a2, b] {
        for st in &list {
            keep(s, st).await;
        }
    }
    let p_row = row(&w.p.record);
    let dir = a.federation_directory();
    // The planner's row for D at the cohort of the binding addressed to C.
    let plan = plan_occurrences(dir.as_ref(), &p, &[]).await.expect("plan");
    let addressed_to_c = OwedScope::Addressed(c.clone());
    let owed_occ = plan
        .owed
        .iter()
        .find(|o| o.device == w.d.pen.iss && o.scope == addressed_to_c)
        .unwrap_or_else(|| panic!("D owes its occurrence addressed to C: {plan:?}"));
    let cites = [record_row.0];
    let head = owed_occ.heads.first().copied().unwrap_or(p_row.0);
    let draft = match owed_occ
        .draft(&w.p.pen, &device_template(&w, &head, &cites, 3_000))
        .expect("planned occurrence")
    {
        PlannedDraft::Addressed {
            withdrawal: false,
            draft,
            ..
        } => draft,
        other => panic!("an addressed occurrence: {other:?}"),
    };
    let occ_p = sign(&w.p, &draft).await;
    let occ_d = sign(&w.d, &further_voice(&occ_p, &w.d.pen).expect("voice")).await;
    for s in [a, a2, b] {
        keep(s, &occ_p).await;
        keep(s, &occ_d).await;
    }
    let plan = plan_occurrences(dir.as_ref(), &p, &[]).await.expect("plan");
    assert!(
        !plan
            .owed
            .iter()
            .any(|o| o.device == w.d.pen.iss && o.scope == addressed_to_c),
        "the addressed occurrence is held: {plan:?}"
    );
    // A withdrawal of the addressed occurrence would carry its addressee, as
    // a binding's does; one of the device-list row at `self` names nobody.
    let of_addressed = claim_withdraw(&w.p.pen, &occ_p, None, 3_500).expect("withdrawal draft");
    assert_eq!(
        text(&of_addressed, "for_key_id").as_deref(),
        Some(c.as_str())
    );
    let of_list = claim_withdraw(&w.p.pen, &list[1], None, 3_500).expect("withdrawal draft");
    assert_eq!(text(&of_list, "for_key_id"), None);
    assert_eq!(text(&of_list, "cohort_scope").as_deref(), Some("self"));

    let by_device = Pen {
        kid: w.d.pen.kid,
        iss: p.clone(),
    };
    // D withdraws P's binding of N1.
    let wd = sign(
        &w.d,
        &claim_withdraw(&by_device, &w.b1.owner, None, 4_000).expect("withdrawal draft"),
    )
    .await;
    let wd_row = keep(a, &wd).await;
    assert!(
        contact_bindings(a, &w.p, &w.c).await.is_empty(),
        "a withdrawal a listed device signs ends the binding"
    );
    assert_eq!(
        ends_of(a, &w.p).await,
        vec![ContactEnd {
            contact: c.clone(),
            node: w.n1.pen.iss.clone(),
            binding: w.b1.row,
            ended_by: wd_row,
            how: EndedBy::Withdrawal,
            at_ms: 4_000,
        }]
    );
    keep(b, &wd).await;
    assert!(
        contact_bindings(b, &w.p, &w.c).await.is_empty(),
        "and at the contact's node"
    );

    // P accepts C again; D revokes that binding.
    let again = bound(&w.p, &w.p.pen, &w.n1, Some(&c), 5_000).await;
    keep_bound(&[a, a2, b], &again).await;
    assert_eq!(
        contact_bindings(a, &w.p, &w.c).await,
        vec![(w.n1.pen.iss.clone(), again.row)]
    );
    let rev = sign(
        &w.d,
        &revoke_owner_binding(
            &by_device,
            &KeyRevocation {
                revoked_key: &w.n1.pen.iss,
                revoked_after_ms: None,
                placement: GrantPlacement::Federation,
                cites: &[],
                trusted_through: &[],
                asserted_at_ms: 6_000,
            },
            &again.row.0,
        )
        .expect("revocation draft"),
    )
    .await;
    let rev_row = keep(a, &rev).await;
    assert!(
        contact_bindings(a, &w.p, &w.c).await.is_empty(),
        "a revocation a listed device signs ends the binding"
    );
    let ends = ends_of(a, &w.p).await;
    assert!(
        ends.iter().any(|e| e.binding == again.row
            && e.ended_by == rev_row
            && e.how == EndedBy::Revocation
            && e.at_ms == 6_000),
        "listed as the owner's revocation: {ends:?}"
    );
    keep(b, &rev).await;
    assert!(
        contact_bindings(b, &w.p, &w.c).await.is_empty(),
        "and at the contact's node"
    );

    // No live binding is addressed to C: D's addressed occurrence is owed
    // its withdrawal.
    let plan = plan_occurrences(dir.as_ref(), &p, &[]).await.expect("plan");
    let owed_end = plan
        .withdrawals
        .iter()
        .find(|x| x.device == w.d.pen.iss && x.scope == addressed_to_c)
        .unwrap_or_else(|| panic!("D owes the end of its addressed occurrence: {plan:?}"));
    let head = owed_end.heads.first().copied().unwrap_or(p_row.0);
    let cites = [p_row.0];
    let end_draft = match owed_end
        .draft(
            &w.p.pen,
            &Eviction {
                placement: GrantPlacement::SelfScope,
                identity_key_id: &p,
                occurrence_key_id: &w.d.pen.iss,
                author: None,
                for_key_id: None,
                revoked_at_ms: 7_000,
                effective_at_ms: 7_000,
                head: &head,
                further_heads: &[],
                cites: &cites,
                trusted_through: &[],
                asserted_at_ms: 7_000,
            },
        )
        .expect("planned withdrawal")
    {
        PlannedDraft::Addressed {
            withdrawal: true,
            draft,
            ..
        } => draft,
        other => panic!("an addressed withdrawal: {other:?}"),
    };
    assert_eq!(text(&end_draft, "for_key_id").as_deref(), Some(c.as_str()));
    let end = sign(&w.p, &end_draft).await;
    let end_row = keep(a, &end).await;
    keep(a2, &end).await;
    keep(b, &end).await;
    let r = offered(t, &end).await;
    assert!(is_not_recipient(&r), "a stranger's node refuses it: {r:?}");
    assert_eq!(held(t, &end_row).await, 0, "and keeps nothing");
    let plan = plan_occurrences(dir.as_ref(), &p, &[]).await.expect("plan");
    assert!(
        !plan.withdrawals.iter().any(|x| x.scope == addressed_to_c)
            && !plan.owed.iter().any(|x| x.scope == addressed_to_c),
        "nothing more is planned for the ended contact: {plan:?}"
    );
}

/// CC 2.6.8 (the end by its past): "A binding concurrent with the end
/// (another device that had not seen it) stands until that device withdraws
/// it. So on first sight of the end, a device drops the contact and signs
/// nothing new."
///
/// P removes C at N1; the contact's node receives the end and P's other node
/// N2 does not yet. N2 still reads the contact and owes its own binding, and
/// signs it: the contact's node takes it, and the contact is open there again
/// through N2's binding. N2 then sees the end: nothing more is owed on any
/// node, the end is listed with its instant, and N2's own binding still
/// stands. N2 withdraws it: no store reads the contact. Accepted again after
/// the ends, the contact is owed on both nodes.
async fn a_node_that_has_not_seen_the_end(dsns: [&str; 4]) {
    let w = net(dsns).await;
    let (a, a2, b) = (&w.n1.engine, &w.n2.engine, &w.nc.engine);
    let (p, c) = (w.p.pen.iss.clone(), w.c.pen.iss.clone());
    let (n1, n2) = (w.n1.pen.iss.clone(), w.n2.pen.iss.clone());
    let accepted = vec![(c.clone(), 1_000u64)];

    let end = sign(
        &w.p,
        &claim_withdraw(&w.p.pen, &w.b1.owner, None, 4_000).expect("withdrawal draft"),
    )
    .await;
    let end_row = keep(a, &end).await;
    keep(b, &end).await;
    assert!(
        contact_bindings(b, &w.p, &w.c).await.is_empty(),
        "the contact's node read the end"
    );

    // N2 has not seen it.
    assert_eq!(
        contact_bindings(a2, &w.p, &w.c).await,
        vec![(n1.clone(), w.b1.row)],
        "N2 still reads the contact"
    );
    let r = owed(a2, &w.p, &accepted).await;
    assert_eq!(
        duties(&r),
        vec![(n2.clone(), c.clone())],
        "and owes its own binding: {r:?}"
    );
    let b2 = bound(&w.p, &w.p.pen, &w.n2, Some(&c), 5_000).await;
    keep_bound(&[a2, b, a], &b2).await;
    assert_eq!(
        contact_bindings(b, &w.p, &w.c).await,
        vec![(n2.clone(), b2.row)],
        "the contact is open at the contact's node through N2's binding"
    );

    // N2 sees the end.
    keep(a2, &end).await;
    let r = owed(a2, &w.p, &accepted).await;
    assert!(
        duties(&r).is_empty(),
        "nothing is owed for an ended contact, on N1 either: {r:?}"
    );
    let ends = ends_of(a2, &w.p).await;
    assert_eq!(
        ends,
        vec![ContactEnd {
            contact: c.clone(),
            node: n1.clone(),
            binding: w.b1.row,
            ended_by: end_row,
            how: EndedBy::Withdrawal,
            at_ms: 4_000,
        }]
    );
    assert_eq!(
        contact_bindings(a2, &w.p, &w.c).await,
        vec![(n2.clone(), b2.row)],
        "N2's own binding stands until N2 withdraws it"
    );

    // N2 drops the contact: it withdraws its own binding.
    let end2 = sign(
        &w.p,
        &claim_withdraw(&w.p.pen, &b2.owner, None, 6_000).expect("withdrawal draft"),
    )
    .await;
    for s in [a2, b, a] {
        keep(s, &end2).await;
    }
    for (at, s) in [("N1", a), ("N2", a2), ("the contact's node", b)] {
        assert!(
            contact_bindings(s, &w.p, &w.c).await.is_empty(),
            "no live binding addressed to the contact at {at}"
        );
    }
    let latest = a.contact_ends(&p).await.expect("ends").latest();
    assert_eq!(latest.get(&c), Some(&6_000), "{latest:?}");
    for (at, s) in [("N1", a), ("N2", a2)] {
        let r = owed(s, &w.p, &accepted).await;
        assert!(duties(&r).is_empty(), "nothing is owed at {at}: {r:?}");
        let r = owed(s, &w.p, &[(c.clone(), 6_000)]).await;
        assert_eq!(
            duties(&r),
            vec![(n1.clone(), c.clone()), (n2.clone(), c.clone())]
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>(),
            "an acceptance at the instant of the end is not ended by it, at {at}: {r:?}"
        );
    }
}

/// CC 2.6.8: "A contact is a live addressed binding, so any end of that
/// binding ends the contact"; "A binding of the same person to the same
/// contact with the end in its past is a fresh contact, and it is owed."
///
/// The end is the person's and the contact's, not one node's and not every
/// contact's. P accepted C and a second contact T; only N1 is bound, to C.
/// Before the end N2 owes its binding to C and both nodes owe one to T. P
/// ends C at N1. On both of P's nodes nothing is owed to C, N2 included,
/// which never held a binding addressed to C; T is owed as before. An
/// acceptance of C before the end owes nothing; one at the end's instant or
/// after it is a fresh contact, owed on both nodes.
async fn an_end_on_one_node_ends_the_contact_for_the_person(dsns: [&str; 4]) {
    let w = net(dsns).await;
    let (a, a2) = (&w.n1.engine, &w.n2.engine);
    let (c, t) = (w.c.pen.iss.clone(), w.t.pen.iss.clone());
    let (n1, n2) = (w.n1.pen.iss.clone(), w.n2.pen.iss.clone());
    let both_owe = |contact: &str| {
        let mut v = vec![
            (n1.clone(), contact.to_owned()),
            (n2.clone(), contact.to_owned()),
        ];
        v.sort();
        v
    };
    let accepted = vec![(c.clone(), 1_000u64), (t.clone(), 1_000u64)];
    let mut before = both_owe(&t);
    before.push((n2.clone(), c.clone()));
    before.sort();
    for (at, s) in [("N1", a), ("N2", a2)] {
        let r = owed(s, &w.p, &accepted).await;
        assert_eq!(duties(&r), before, "before the end, at {at}: {r:?}");
    }

    let end = sign(
        &w.p,
        &claim_withdraw(&w.p.pen, &w.b1.owner, None, 4_000).expect("withdrawal draft"),
    )
    .await;
    keep(a, &end).await;
    keep(a2, &end).await;
    for (at, s) in [("N1", a), ("N2", a2)] {
        let r = owed(s, &w.p, &accepted).await;
        assert_eq!(
            duties(&r),
            both_owe(&t),
            "the ended contact owes nothing on either node, the other contact is owed, at {at}: \
             {r:?}"
        );
        for (accepted_at, fresh) in [(3_999u64, false), (4_000, true), (4_001, true)] {
            let r = owed(s, &w.p, &[(c.clone(), accepted_at)]).await;
            let want = if fresh { both_owe(&c) } else { Vec::new() };
            assert_eq!(
                duties(&r),
                want,
                "accepted at {accepted_at}, the end at 4000, at {at}: {r:?}"
            );
        }
    }
}

// ── per backend ─────────────────────────────────────────

/// Each scenario runs on a large stack (a debug build's door frames, four
/// stores deep).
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

macro_rules! four_stores {
    ($name:ident, $body:ident) => {
        mod $name {
            use super::*;
            #[test]
            fn sqlite() {
                big(|| $body(["sqlite::memory:"; 4]));
            }
            #[cfg(feature = "postgres")]
            #[test]
            fn postgres() {
                big(|| async {
                    let mut dbs: Vec<(String, String, String)> = Vec::new();
                    for _ in 0..4 {
                        let Some(db) = fresh_pg::fresh_pg().await else {
                            eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                            return;
                        };
                        dbs.push(db);
                    }
                    $body([&dbs[0].0, &dbs[1].0, &dbs[2].0, &dbs[3].0]).await;
                    for (_, base, name) in &dbs {
                        fresh_pg::drop_pg(base, name).await;
                    }
                });
            }
        }
    };
}

four_stores!(
    withdrawal_reaches_contact,
    a_withdrawal_reaches_the_contact_and_no_other_node
);
four_stores!(
    owners_revocation_placement,
    an_owners_revocation_is_placed_as_a_key_row
);
four_stores!(
    composer_states_addressee,
    a_withdrawal_states_the_addressee_and_no_other_family_member
);
four_stores!(listed_device_ends, a_listed_devices_end_is_the_persons);
four_stores!(node_without_the_end, a_node_that_has_not_seen_the_end);
four_stores!(
    end_is_the_persons,
    an_end_on_one_node_ends_the_contact_for_the_person
);
