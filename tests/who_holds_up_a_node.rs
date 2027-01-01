//! v63.10.0 — **nobody holds up what is asked about a node**: who owns it, what consents
//! about it stand, what its own next consent names, whose keys it is linked to. Anybody can
//! write a row about somebody else's node, naming whatever they like. Such a row changes no
//! answer and stops none, also where it names a row nobody has, or one that cannot be read.
//!
//! Every row here is signed and goes through the door.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;
#[allow(unused_macros)]
#[path = "common/unread_world.rs"]
mod world;

use ciris_persist::ask::accord_root::owner_of;
use ciris_persist::ask::claims::{consent_may_send, ConsentCoverage};
use ciris_persist::ask::consent::{
    capacity_consent, community_trust_consent, community_trust_refs, consent_refs,
};
use ciris_persist::ask::moderation::{refuse_peer, refused_at, RefusedPeer};
use ciris_persist::ask::produce::{
    claim_withdraw, consent_grant, consent_row, evict_device, further_voice, key_record,
    occurrence, owner_binding, BindingScope, ClaimScope, ConsentStatement, Eviction,
    GrantPlacement, KeyRecord, Occurrence, Pen, ReplicationGrant,
};
use ciris_persist::ask::seats::{linked_keys_of, person_keys, person_of_key, AskError, Reader};
use ciris_persist::federation::edition2::emit::{family_of_statement, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::row_ref;
use std::collections::BTreeSet;
use world::{
    add_at, person, put, records_for_two_rooms, redraft, set_member, sign, t, with_also_cites,
    with_ref, Person,
};

/// A row nobody has.
const GONE: [u8; 32] = [0x77; 32];
const AT: u64 = 1_700_000_000_000;

fn id(st: &[u8]) -> RowId {
    RowId::of_statement(st).expect("row id")
}

/// A node and its owner, and a peer of the owner's too that the node lets have some rows.
struct Scene {
    owner: Person,
    node: Person,
    peer: Person,
    /// A device that was on the owner's list and was put off it.
    gone: Person,
    x: Person,
    binding: Vec<u8>,
    /// The owner's grant for the node, to the peer.
    grant: Vec<u8>,
    /// The record of a device that is on no list, as the stranger makes one.
    record: RowId,
}

/// `by` binds `node`; with `both` the node signs it too.
async fn bound(by: &Person, node: &Person, both: bool) -> Vec<Vec<u8>> {
    let scopes = ["infra:serve".to_owned()];
    let at = BindingScope::Federation;
    let d = owner_binding(&by.pen, &node.pen.iss, &scopes, &at, 500).expect("a binding");
    let st = sign(by, &d).await;
    if !both {
        return vec![st];
    }
    let voice = sign(node, &further_voice(&st, &node.pen).expect("voice")).await;
    vec![st, voice]
}

/// The key record of `device`, a further one of `person`'s, signed by itself.
async fn device_record(device: &Person, person: &Person) -> Vec<u8> {
    let record = KeyRecord {
        key: &device.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&person.pen.iss),
    };
    sign(device, &key_record(&record).expect("a record")).await
}

/// `device` comes on `owner`'s list, by both; the row that adds it.
async fn comes(e: &Engine, owner: &Person, device: &Person) -> RowId {
    let record = device_record(device, owner).await;
    put(e, &record, "a device's record").await;
    let head = id(&owner.record);
    let d = occurrence(&owner.pen, &add_at(owner, &head, device, 2_000)).expect("an add");
    let add = sign(owner, &d).await;
    put(e, &add, "it is added").await;
    let more = sign(device, &further_voice(&add, &device.pen).expect("voice")).await;
    put(e, &more, "it agrees").await;
    id(&add)
}

/// `device`, which `add` put on `owner`'s list, is put off it again, by both. What it signed as
/// the owner up to `trusted` stays the owner's.
async fn goes(e: &Engine, owner: &Person, device: &Person, add: &RowId, trusted: &[RowId]) {
    let record = id(&device_record(device, owner).await);
    let trusted: Vec<[u8; 32]> = trusted.iter().map(|r| r.0).collect();
    let o = &owner.pen.iss;
    let off = Eviction {
        placement: GrantPlacement::SelfScope,
        identity_key_id: o,
        occurrence_key_id: &device.pen.iss,
        author: None,
        for_key_id: None,
        revoked_at_ms: 3_000,
        effective_at_ms: 3_000,
        head: &add.0,
        further_heads: &[],
        cites: &[record.0, add.0],
        trusted_through: &trusted,
        asserted_at_ms: 3_000,
    };
    let off = sign(owner, &evict_device(&owner.pen, &off).expect("a removal")).await;
    put(e, &off, "it is taken off").await;
    let theirs = Pen {
        kid: device.pen.kid,
        iss: o.clone(),
    };
    let more = sign(device, &further_voice(&off, &theirs).expect("voice")).await;
    put(e, &more, "it agrees to that too").await;
    let now = person_keys(e.federation_directory().as_ref(), o).await;
    assert_eq!(now.expect("the list"), BTreeSet::from([o.clone()]));
}

async fn scene(dsn: &str) -> Scene {
    let (owner, node, peer, gone, x) = (
        person(dsn).await,
        person(dsn).await,
        person(dsn).await,
        person(dsn).await,
        person(dsn).await,
    );
    for p in [&owner, &x] {
        put(&node.engine, &p.record, "a person's record").await;
    }
    for p in [&node, &peer] {
        let record = KeyRecord {
            key: &p.key,
            identity_types: &["node"],
            asserted_at_ms: 0,
            valid_until_ms: None,
            evidence: None,
            room: None,
            issuer: None,
        };
        let record = sign(p, &key_record(&record).expect("a record")).await;
        put(&node.engine, &record, "a node's record").await;
    }
    let binding = bound(&owner, &node, true).await;
    let theirs = bound(&owner, &peer, true).await;
    for st in binding.iter().chain(&theirs) {
        put(&node.engine, st, "both nodes are the owner's").await;
    }
    let add = comes(&node.engine, &owner, &gone).await;
    // The owner lets the node send the peer its traces.
    let by_owner = ReplicationGrant {
        for_key: Some(&node.pen.iss),
        ..to_send(&peer, &[])
    };
    let d = consent_grant(&owner.pen, &by_owner).expect("a grant");
    let grant = sign(&owner, &d).await;
    let row = put(&node.engine, &grant, "the owner's grant for the node").await;
    // The removal names the grant, so whoever reads the owner's list meets it there.
    goes(&node.engine, &owner, &gone, &add, &[row]).await;
    let record = device_record(&person(dsn).await, &x).await;
    let record = put(&node.engine, &record, "a device of nobody's list").await;
    Scene {
        binding: binding[0].clone(),
        owner,
        node,
        peer,
        gone,
        x,
        grant,
        record,
    }
}

/// `who` takes back the consent to having their capacity read.
fn refuses(who: &str) -> ConsentStatement<'_> {
    ConsentStatement {
        dimension: "consent:state:revoked:v1",
        subject: who,
        consent_scope: None,
        for_key: None,
        body: None,
        scope: ClaimScope::Federation,
        valid_until_ms: None,
        replaces: None,
        head: None,
        voice: None,
        prev: None,
        cites: &[],
        asserted_at_ms: AT,
    }
}

/// What lets `peer` have the traces of a node: among one owner's nodes, or in the open over
/// the two bindings `cites`.
fn to_send<'a>(peer: &'a Person, cites: &'a [[u8; 32]]) -> ReplicationGrant<'a> {
    ReplicationGrant {
        peer: &peer.pen.iss,
        classes: &["trace:"],
        for_key: None,
        valid_until_ms: None,
        scope: if cites.is_empty() {
            ClaimScope::SelfCollective
        } else {
            ClaimScope::Federation
        },
        cites,
        cohorts: None,
        asserted_at_ms: AT,
        replaces: None,
    }
}

impl Scene {
    /// Everything asked here about the node, each answer without the rows it calls waiting.
    async fn asked(&self) -> Vec<(&'static str, String)> {
        let dir = self.node.engine.federation_directory();
        let dir = dir.as_ref();
        let (o, n, p) = (&self.owner.pen.iss, &self.node.pen.iss, &self.peer.pen.iss);
        fn say<T: std::fmt::Debug, E: std::fmt::Display>(r: Result<T, E>) -> String {
            r.map_or_else(|e| format!("FAILS: {e}"), |v| format!("{v:?}"))
        }
        let owner = owner_of(dir, n, Reader::Everyone).await;
        let sends = self.sends().await;
        let capacity = capacity_consent(dir, p, n, None, None).await;
        let trust = community_trust_consent(dir, n, None).await;
        vec![
            (
                "whose key the owner's is",
                say(person_of_key(dir, o, Reader::Everyone).await),
            ),
            ("owner", say(owner.map(|r| r.owner))),
            (
                "may send",
                say(Ok::<_, AskError>((sends.grant, sends.grants))),
            ),
            (
                "capacity",
                say(capacity.map(|mut c| {
                    c.waiting.clear();
                    c
                })),
            ),
            (
                "trust",
                say(trust.map(|mut c| {
                    c.waiting.clear();
                    c
                })),
            ),
            ("its refs", say(consent_refs(dir, n, n).await)),
            (
                "the owner's refs",
                say(community_trust_refs(dir, o, n).await),
            ),
            ("refuses the peer", say(refused_at(dir, n, p).await)),
            ("its links", say(linked_keys_of(dir, n).await)),
            ("the owner's links", say(linked_keys_of(dir, o).await)),
        ]
    }

    /// Whether the node may send the peer a trace.
    async fn sends(&self) -> ConsentCoverage {
        let dir = self.node.engine.federation_directory();
        let (n, p) = (&self.node.pen.iss, &self.peer.pen.iss);
        let now = Some(AT as i64 + 10);
        let read = consent_may_send(dir.as_ref(), n, p, "trace:x:v1", None, now).await;
        read.expect("it is told")
    }

    /// `d` of the stranger, about the node, drafted again with `edit`.
    async fn drafted(&self, d: &Draft, edit: impl FnOnce(&mut Vec<(Value, Value)>)) -> Vec<u8> {
        let plain = sign(&self.x, d).await;
        let (family, row_type) = family_of_statement(&plain).expect("a family");
        let about = &self.node.pen.iss;
        let d = redraft(&self.x.pen, d, about, &row_type, &family, edit);
        sign(&self.x, &d).await
    }

    /// The device that was put off the owner's list comes on the stranger's.
    async fn taken_in(&self) -> Vec<Vec<u8>> {
        let record = device_record(&self.gone, &self.x).await;
        let cites = [id(&record).0];
        let head = id(&self.x.record);
        let add = Occurrence {
            cites: &cites,
            ..add_at(&self.x, &head, &self.gone, 3_500)
        };
        let add = occurrence(&self.x.pen, &add).expect("an add");
        let add = sign(&self.x, &add).await;
        let voice = further_voice(&add, &self.gone.pen).expect("voice");
        let voice = sign(&self.gone, &voice).await;
        vec![record, add, voice]
    }

    /// The device that was put off takes `target` back, a row about `sub`, in the owner's name and
    /// over a row nobody has.
    async fn gone_takes_back(&self, target: &[u8], sub: &Person) -> Vec<u8> {
        let theirs = Pen {
            kid: self.gone.pen.kid,
            iss: self.owner.pen.iss.clone(),
        };
        let d = claim_withdraw(&theirs, target, None, AT + 2).expect("a withdrawal");
        let plain = sign(&self.gone, &d).await;
        let (family, row_type) = family_of_statement(&plain).expect("a family");
        let d = redraft(&theirs, &d, &sub.pen.iss, &row_type, &family, |m| {
            with_also_cites(m, &[GONE]);
        });
        sign(&self.gone, &d).await
    }

    /// What a stranger can write about the node, or about themselves where every node looks.
    async fn rows(&self, dsn: &str) -> Vec<(&'static str, Vec<Vec<u8>>)> {
        let me = &self.x.pen;
        let ends = claim_withdraw(me, &self.binding, None, AT).expect("a withdrawal");
        let mut out = Vec::new();
        for (said, target) in [
            ("takes back a row nobody has", GONE),
            ("takes back a device's record", self.record.0),
        ] {
            let st = self.drafted(&ends, |m| with_ref(m, "target", row_ref(&target)));
            out.push((said, vec![st.await]));
        }
        // The binding itself, after such a record.
        for (said, role) in [
            ("takes back the binding, at a record", "head"),
            ("takes back the binding, after a record", "prev"),
        ] {
            let st = self.drafted(&ends, |m| with_ref(m, role, row_ref(&self.record.0)));
            out.push((said, vec![st.await]));
        }
        let half = bound(&self.x, &self.node, false).await;
        out.push(("half a binding", half.clone()));
        // The same, and a statement in the node's name by a key that is not the node's.
        let other = person(dsn).await;
        let as_node = Pen {
            kid: other.pen.kid,
            iss: self.node.pen.iss.clone(),
        };
        let said = further_voice(&half[0], &as_node).expect("voice");
        let said = sign(&other, &said).await;
        out.push((
            "half a binding, and a word nothing proves",
            [half, vec![said]].concat(),
        ));
        // The owner's first key on the stranger's list, which it said nothing of.
        let head = id(&self.x.record);
        let add = occurrence(me, &add_at(&self.x, &head, &self.owner, 3_600)).expect("an add");
        out.push(("adds the owner's key", vec![sign(&self.x, &add).await]));
        // A grant to somebody, which every node reads: over the stranger's own half binding,
        // and in a series after the record.
        let half = bound(&self.x, &person(dsn).await, false).await.remove(0);
        let other = bound(&self.x, &person(dsn).await, false).await.remove(0);
        let cites = [id(&half).0, id(&other).0];
        let d = consent_grant(me, &to_send(&self.peer, &cites)).expect("a grant");
        let over_half = sign(&self.x, &d).await;
        out.push(("a grant over halves", vec![half, other, over_half]));
        let d = consent_grant(me, &to_send(&self.peer, &cites)).expect("a grant");
        let to = self.peer.pen.iss.clone();
        let plain = sign(&self.x, &d).await;
        let (family, row_type) = family_of_statement(&plain).expect("a family");
        let d = redraft(me, &d, &to, &row_type, &family, |m| {
            with_also_cites(m, &[id(&self.x.record).0, id(&self.peer.record).0]);
            with_ref(m, "prev", row_ref(&self.record.0));
        });
        out.push(("a grant after a record", vec![sign(&self.x, &d).await]));
        // The grant for the node, taken back over a row nobody has.
        let d = claim_withdraw(me, &self.grant, None, AT + 1).expect("a withdrawal");
        let plain = sign(&self.x, &d).await;
        let (family, row_type) = family_of_statement(&plain).expect("a family");
        let d = redraft(me, &d, &to, &row_type, &family, |m| {
            with_also_cites(m, &[GONE]);
        });
        out.push(("takes back the grant", vec![sign(&self.x, &d).await]));
        // What the owner has to say of the node's consents, by the device that was put off.
        let theirs = Pen {
            kid: self.gone.pen.kid,
            iss: self.owner.pen.iss.clone(),
        };
        let head = id(&self.binding).0;
        let says = ConsentStatement {
            for_key: Some(&self.node.pen.iss),
            head: Some(&head),
            ..refuses(&self.owner.pen.iss)
        };
        let d = consent_row(&theirs, &says).expect("a refusal");
        let plain = sign(&self.gone, &d).await;
        let (family, row_type) = family_of_statement(&plain).expect("a family");
        for (said, prev) in [
            ("a device put off refuses over a row nobody has", GONE),
            ("a device put off refuses after a record", self.record.0),
        ] {
            let d = redraft(&theirs, &d, &theirs.iss, &row_type, &family, |m| {
                with_ref(m, "prev", row_ref(&prev));
            });
            out.push((said, vec![sign(&self.gone, &d).await]));
        }
        // And what it takes back in the owner's name: the binding, and the grant. The same once a
        // stranger has it on their list, too.
        let taken_in = self.taken_in().await;
        for (said, target, sub) in [
            (
                "a device put off takes back the binding",
                &self.binding,
                &self.node,
            ),
            (
                "a device put off takes back the grant",
                &self.grant,
                &self.peer,
            ),
        ] {
            let st = self.gone_takes_back(target, sub).await;
            out.push((said, vec![st.clone()]));
            let said: &'static str =
                Box::leak(format!("{said}, on a stranger's list").into_boxed_str());
            out.push((said, [taken_in.clone(), vec![st]].concat()));
        }
        // A refusal in the node's name.
        let refusal = RefusedPeer {
            node: &self.node.pen.iss,
            peer: &self.peer.pen.iss,
            head: Some(&head),
            asserted_at_ms: AT,
        };
        let d = refuse_peer(me, &refusal).expect("a refusal of a peer");
        out.push(("refuses a peer", vec![sign(&self.x, &d).await]));
        for (said, prev) in [
            ("refuses a peer over a row nobody has", GONE),
            ("refuses a peer after a record", self.record.0),
        ] {
            let st = self.drafted(&d, |m| with_ref(m, "prev", row_ref(&prev)));
            out.push((said, vec![st.await]));
        }
        // A consent in the node's name.
        for (said, dimension, what) in [
            (
                "a consent",
                "consent:state:granted:v1",
                Some("analyze:capacity"),
            ),
            ("a refusal", "consent:state:revoked:v1", None),
        ] {
            let says = ConsentStatement {
                dimension,
                consent_scope: what,
                ..refuses(&me.iss)
            };
            let d = consent_row(me, &says).expect("a consent");
            for (prev, gap) in [
                (GONE, "over a row nobody has"),
                (self.record.0, "after a record"),
            ] {
                let st = self.drafted(&d, |m| {
                    set_member(
                        m,
                        "subject_key_ids",
                        Value::Array(vec![t(&self.node.pen.iss)]),
                    );
                    with_ref(m, "prev", row_ref(&prev));
                });
                let said: &'static str = Box::leak(format!("{said} {gap}").into_boxed_str());
                out.push((said, vec![st.await]));
            }
        }
        out
    }
}

/// With `rooms` the stranger's key is also the key of two rooms.
async fn nobody(dsn: &str, rooms: bool) {
    let first = scene(dsn).await;
    let kinds = first.rows(dsn).await.len();
    let mut wrong: Vec<String> = Vec::new();
    for i in 0..kinds {
        let s = scene(dsn).await;
        if rooms {
            for st in records_for_two_rooms(&s.x).await {
                put(&s.node.engine, &st, "a room key's record").await;
            }
        }
        let before = s.asked().await;
        for (what, said) in &before {
            assert!(!said.starts_with("FAILS"), "{what} at first: {said}");
        }
        let (said, rows) = s.rows(dsn).await.swap_remove(i);
        for st in &rows {
            put(&s.node.engine, st, said).await;
        }
        if said.ends_with("on a stranger's list") {
            let dir = s.node.engine.federation_directory();
            let whose = person_of_key(dir.as_ref(), &s.gone.pen.iss, Reader::Everyone).await;
            assert_eq!(whose.expect("reads").as_ref(), Some(&s.x.pen.iss));
        }
        for ((what, after), (_, before)) in s.asked().await.into_iter().zip(before) {
            if after != before {
                wrong.push(format!("{said}: {what}: {after}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The answer to `what` among those of [`Scene::asked`].
fn said_of(all: &[(&'static str, String)], what: &str) -> String {
    let one = all.iter().find(|(w, _)| *w == what);
    one.map(|(_, said)| said.clone()).expect("it is asked")
}

/// The binding is over where its owner takes it back.
async fn the_owner_does(dsn: &str) {
    let s = scene(dsn).await;
    let d = claim_withdraw(&s.owner.pen, &s.binding, None, AT + 1).expect("a withdrawal");
    let back = sign(&s.owner, &d).await;
    put(&s.node.engine, &back, "it is taken back").await;
    let after = s.asked().await;
    assert_eq!(said_of(&after, "owner"), "None");
    let refs = said_of(&after, "the owner's refs");
    assert!(refs.contains("head: None"), "{after:#?}");
}

/// The owner takes back what they let the node send, in a row that names one nobody has.
/// Nothing is sent on the grant meanwhile, and the answer names both.
async fn a_grant_taken_back(dsn: &str) {
    let s = scene(dsn).await;
    let grant = id(&s.grant);
    assert_eq!(s.sends().await.grant, Some(grant), "the grant moves rows");
    let d = claim_withdraw(&s.owner.pen, &s.grant, None, AT + 1).expect("a withdrawal");
    let plain = sign(&s.owner, &d).await;
    let (family, row_type) = family_of_statement(&plain).expect("a family");
    let to = &s.peer.pen.iss;
    let d = redraft(&s.owner.pen, &d, to, &row_type, &family, |m| {
        with_also_cites(m, &[GONE]);
    });
    let back = sign(&s.owner, &d).await;
    let back = put(&s.node.engine, &back, "taken back over a row nobody has").await;
    let read = s.sends().await;
    assert_eq!((read.grant, read.grants), (None, vec![]), "none meanwhile");
    assert!(read.waiting.contains(&back) && read.waiting.contains(&grant));
}

/// While no record of a node's key is here, nobody can tell whether the node signed what is said
/// in its name, and the door keeps that. So a stranger's binding with a false word of the node's
/// is held when the node's record comes: it is no binding, and the node is its owner's.
async fn a_false_word_of_the_node(dsn: &str) {
    let (owner, node, x) = (person(dsn).await, person(dsn).await, person(dsn).await);
    let e = &owner.engine;
    for p in [&owner, &x] {
        put(e, &p.record, "a person's record").await;
    }
    let half = bound(&x, &node, false).await.remove(0);
    put(e, &half, "a stranger's binding").await;
    let said = further_voice(&half, &node.pen).expect("voice");
    let said = sign(&x, &said).await;
    put(e, &said, "it names the node's key, which did not sign it").await;
    let record = KeyRecord {
        key: &node.key,
        identity_types: &["node"],
        asserted_at_ms: 0,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: None,
    };
    let record = sign(&node, &key_record(&record).expect("a record")).await;
    put(e, &record, "the node's record").await;
    for st in bound(&owner, &node, true).await {
        put(e, &st, "the owner's binding").await;
    }
    let dir = e.federation_directory();
    let read = owner_of(dir.as_ref(), &node.pen.iss, Reader::Everyone).await;
    assert_eq!(read.expect("it is told").owner, Some(owner.pen.iss.clone()));
}

/// The node signed a binding to somebody who never did. A stranger's word in their name makes it
/// none the more: the node is its owner's.
async fn a_false_word_of_the_other_party(dsn: &str) {
    let s = scene(dsn).await;
    let e = &s.node.engine;
    let never = person(dsn).await;
    put(e, &never.record, "somebody's record").await;
    let theirs = bound(&never, &s.node, true).await;
    put(e, &theirs[1], "the node's word alone").await;
    let as_them = Pen {
        kid: s.x.pen.kid,
        iss: never.pen.iss.clone(),
    };
    let said = further_voice(&theirs[0], &as_them).expect("voice");
    let said = sign(&s.x, &said).await;
    put(e, &said, "a stranger's word in the other's name").await;
    let dir = e.federation_directory();
    let read = owner_of(dir.as_ref(), &s.node.pen.iss, Reader::Everyone).await;
    let owner = read.expect("it is told").owner;
    assert_eq!(owner, Some(s.owner.pen.iss.clone()));
}

/// Kernel 0.18.0 (CIRISConstitution#335, CC 2.6.1.7: an occurrence "never binds a `node` or
/// `agent` key under" a person): a row that puts a node's key on its owner's list of devices makes
/// it no device of theirs where it names what the key says of itself. Where it names nothing of
/// that, the place is a device's, whatever the key has said or says later. Neither answer hangs
/// on when the record arrives.
async fn a_nodes_key_is_its_own(dsn: &str) {
    for (names_it, record_first) in [(true, true), (true, false), (false, true), (false, false)] {
        let (owner, node) = (person(dsn).await, person(dsn).await);
        let e = &owner.engine;
        put(e, &owner.record, "a person's record").await;
        let record = KeyRecord {
            key: &node.key,
            identity_types: &["node"],
            asserted_at_ms: 1_000,
            valid_until_ms: None,
            evidence: None,
            room: None,
            issuer: None,
        };
        let record = sign(&node, &key_record(&record).expect("a record")).await;
        if record_first {
            put(e, &record, "the node's record").await;
        }
        let (head, named) = (id(&owner.record), [id(&record).0]);
        let add = Occurrence {
            cites: if names_it { &named } else { &[] },
            ..add_at(&owner, &head, &node, 2_000)
        };
        let add = sign(&owner, &occurrence(&owner.pen, &add).expect("an add")).await;
        put(e, &add, "the owner adds the node's key").await;
        let more = sign(&node, &further_voice(&add, &node.pen).expect("voice")).await;
        put(e, &more, "the node agrees").await;
        if !record_first {
            put(e, &record, "the node's record").await;
        }
        let (dir, o) = (e.federation_directory(), &owner.pen.iss);
        let keys = person_keys(dir.as_ref(), o).await.expect("the list");
        let mut are = BTreeSet::from([o.clone()]);
        are.extend((!names_it).then(|| node.pen.iss.clone()));
        assert_eq!(keys, are, "named: {names_it}, held first: {record_first}");
    }
}

/// Run on a big stack: a debug build's scene does not fit a test thread's.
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
    ($sqlite:ident, $postgres:ident, |$dsn:ident| $body:expr) => {
        #[test]
        fn $sqlite() {
            big(|| async {
                let $dsn = "sqlite::memory:";
                Box::pin($body).await;
            });
        }

        #[cfg(feature = "postgres")]
        #[test]
        fn $postgres() {
            big(|| async {
                let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                    eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                    return;
                };
                let $dsn = dsn.as_str();
                Box::pin($body).await;
                fresh_pg::drop_pg(&base, &name).await;
            });
        }
    };
}

both!(
    nobody_holds_up_what_is_asked_about_a_node_sqlite,
    nobody_holds_up_what_is_asked_about_a_node_postgres,
    |dsn| nobody(dsn, false)
);
both!(
    nobody_with_a_key_of_two_rooms_does_sqlite,
    nobody_with_a_key_of_two_rooms_does_postgres,
    |dsn| nobody(dsn, true)
);
both!(
    what_the_owner_takes_back_is_taken_back_sqlite,
    what_the_owner_takes_back_is_taken_back_postgres,
    |dsn| the_owner_does(dsn)
);
both!(
    a_nodes_key_on_a_persons_list_is_its_own_key_sqlite,
    a_nodes_key_on_a_persons_list_is_its_own_key_postgres,
    |dsn| a_nodes_key_is_its_own(dsn)
);
both!(
    a_grant_taken_back_in_a_row_that_waits_sends_nothing_sqlite,
    a_grant_taken_back_in_a_row_that_waits_sends_nothing_postgres,
    |dsn| a_grant_taken_back(dsn)
);
both!(
    a_false_word_in_a_nodes_name_binds_nobody_sqlite,
    a_false_word_in_a_nodes_name_binds_nobody_postgres,
    |dsn| a_false_word_of_the_node(dsn)
);
both!(
    a_false_word_of_an_owner_who_never_signed_binds_nobody_sqlite,
    a_false_word_of_an_owner_who_never_signed_binds_nobody_postgres,
    |dsn| a_false_word_of_the_other_party(dsn)
);
