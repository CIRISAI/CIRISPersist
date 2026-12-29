//! The power goes while the doors are under way that `ceg_door_cuts.rs`, `ceg_more_cuts.rs` and `ceg_agent_cuts.rs` leave out
//! (CIRISPersist#1389, `design/ceg-store/step2/CUTS.md`). Each is cut on a store where all is well, and on one that **lost records
//! of its own**: it goes on serving, so its doors must come to their end too.
#![cfg(all(feature = "ceg-under-test", feature = "test-anchor"))]

#[path = "common/door_cuts.rs"]
mod door_cuts;
#[path = "common/erase_scene.rs"]
#[allow(unused_imports)]
mod erase_scene;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ceg_store::sim::SimFiles;
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::federation::edition2::emit::{key_record_draft, sorted_map};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use door_cuts::*;
use ed25519_dalek::SigningKey;
use erase_scene::*;
use std::rc::Rc;
use std::sync::Arc;

const M: &str = "ceg::memory:";

/// One test moves the clock of the process.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn row(statement: &[u8]) -> RowId {
    RowId::of_statement(statement).expect("a row")
}

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// The signer of [`person`] with this seed.
fn signer(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "kept-row").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("kept-row-{seed}"),
        Some(Arc::new(mldsa)),
        Some("kept-row".into()),
    ))
}

/// A person's node, on which the keys of these seeds are this device's.
fn node(seed: u8, own: &'static [u8]) -> Start {
    Box::new(move |address| {
        Box::pin(async move {
            let engine = person(seed, &address).await.engine;
            let mut keys = std::collections::BTreeSet::new();
            for s in own {
                keys.insert(signer(*s).federation_id().await);
            }
            engine.set_local_device_keys(keys).await.expect("the keys");
            engine
        })
    })
}

/// A disk with a store that lost facts, and says so at each open.
fn lost_disk() -> SimFiles {
    let mut disk = SimFiles::new().disk();
    let said = b"the log of facts has lost records\n".to_vec();
    disk.0.insert("facts-lost".into(), Arc::new(said));
    SimFiles::from_disk(disk, true).deletes_are_safe()
}

/// A store where all is well, and one that lost facts.
fn both() -> [(&'static str, SimFiles); 2] {
    [("", new_disk()), (", records lost", lost_disk())]
}

/// All statements a node holds, in the order in which they came.
async fn held_by(e: &Engine) -> Vec<Vec<u8>> {
    let dir = e.federation_directory();
    let all = dir.edition2_statements_since(None, 1000).await;
    all.expect("the feed")
        .into_iter()
        .map(|s| s.bytes)
        .collect()
}

fn all_of(statements: &[Vec<u8>]) -> Door {
    puts(&statements.iter().collect::<Vec<_>>())
}

fn short(said: &impl std::fmt::Debug) -> String {
    format!("{said:?}").chars().take(160).collect()
}

/// The content keys of a node, made if it has none.
async fn kem_of(e: &Engine) -> (Vec<u8>, Vec<u8>) {
    let id = e.local_identity_aggregate(None, None).await.expect("keys");
    let of = |s: Option<String>| BASE64.decode(s.expect("a key")).expect("base64");
    (
        of(id.content_x25519_pubkey_b64),
        of(id.content_ml_kem_768_pubkey_b64),
    )
}

/// A person's note to themselves with a hidden text: without it, and as it is presented.
async fn note(p: &Person, text: &str, at: u64) -> (Vec<u8>, Vec<u8>) {
    use ciris_persist::federation::edition2::emit::{draft_row, family_of_dimension};
    use ciris_persist::federation::erasable;
    let dim = "chat:message:v1";
    let payload = sorted_map(vec![
        (t("dimension"), t(dim)),
        (t("author"), t(&p.pen.iss)),
        (t("asserted_at"), Value::Uint(at)),
        (t("cohort_scope"), t("self")),
        (t("body"), Value::Map(vec![(t("note"), t(text))])),
    ]);
    let family = family_of_dimension(dim).expect("a family");
    let (kid, iss) = (&p.pen.kid, &p.pen.iss);
    let clear = draft_row(kid, iss, iss, "scores", &family, &payload).expect("a draft");
    let blind = erasable::seal_draft(&clear, &["body.note"]).expect("sealed");
    let bare = p.engine.sign_draft(&blind.draft).await.expect("signed");
    let shown = erasable::with_disclosures(&bare, &blind.disclosures.disclosures);
    (bare, shown.expect("presented"))
}

/// The rows that add `device` under `person`, its content keys stated: the person's record, the device's, and two voices.
async fn added(
    p: &Person,
    device: &Person,
    at: u64,
    kem: Option<&(Vec<u8>, Vec<u8>)>,
) -> Vec<Vec<u8>> {
    let scratch = person(0xE0, M).await.engine;
    puts(&[&p.record])(&scratch).await;
    let kem = kem.map(|(x, k)| (&x[..], &k[..]));
    add_device_with(&scratch, p, device, at, true, None, kem).await;
    held_by(&scratch).await
}

/// A person's first device holds a note, and a second device is added: the note's key is wrapped for it, and it is told so.
#[tokio::test]
async fn a_device_is_added_and_gets_the_keys() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (p, d) = (person(0xC1, M).await, person(0xC2, M).await);
    let (_, shown) = note(&p, "only my devices read it", 500).await;
    let rows = added(&p, &d, 600, Some(&kem_of(&d.engine).await)).await;
    let (last, first) = rows.split_last().expect("rows");
    let known = all_of(first);
    let has_note = puts(&[&shown]);
    let (me, person_of) = (d.pen.iss.clone(), p.pen.iss.clone());
    let (last, note) = (last.clone(), row(&shown));
    // whatever was cut: once the device is on the list and the door or the sweep has run, this node gives it the note
    let is_given = |ask: Door| -> Door {
        let (me, person_of, ask) = (me.clone(), person_of.clone(), Rc::new(ask));
        Box::new(move |e| {
            let (me, person_of, ask) = (me.clone(), person_of.clone(), ask.clone());
            Box::pin(async move {
                let said = ask(e).await;
                let dir = e.federation_directory();
                let everyone = ciris_persist::ask::seats::Reader::Everyone;
                let list = ciris_persist::ask::seats::devices_of(
                    dir.as_ref(),
                    &person_of,
                    false,
                    everyone,
                );
                let on_it = list.await.expect("a list").iter().any(|d| d.key == me);
                let got = e.fetch_disclosures(&me, &note).await.expect("asked");
                let sealed = matches!(got, ciris_persist::ask::disclosures::Fetched::Sealed(_));
                assert_eq!(sealed, on_it, "the note goes to who is on the list");
                format!("{said}, on the list: {on_it}")
            })
        })
    };
    let add = is_given(puts(&[&last]));
    let again = is_given(Box::new(|e| {
        Box::pin(async move { short(&e.regrant_content(None).await) })
    }));
    for (how, files) in both() {
        cut(
            &format!("a device is added{how}"),
            &files,
            &node(0xC1, &[]),
            &[&known, &has_note],
            &add,
            &[("the host's sweep of the grants", &again)],
        )
        .await
        // the signed row of the grant is not written any more, for the grant is there. The device gets the note from here all the same
        .is(
            &[
                "put_edition2_statement",
                "replace_at_rest_grant",
                "put_edition2_statement",
            ],
            &[(
                "+1 BLOB_GRANT, +1 identity:occurrence",
                "-1 key_grant:.axis",
            )],
        );
    }
}

/// The other device gets the note from the first, sealed, with the key wrapped for it.
#[tokio::test]
async fn sealed_words_come_from_a_peer() {
    let _one = ONE_AT_A_TIME.lock().await;
    use ciris_persist::ask::disclosures::Fetched;
    for (how, files) in both() {
        let p = person(0xC1, M).await;
        // the key pair of the second device is on its own disk from here on
        let start = node(0xC2, &[]);
        let place = Named::new(&files);
        let d = person(0xC2, &place.address()).await;
        let rows = added(&p, &d, 600, Some(&kem_of(&d.engine).await)).await;
        drop(d);
        let (bare, shown) = note(&p, "only my devices read it", 500).await;
        all_of(&rows)(&p.engine).await;
        puts(&[&shown])(&p.engine).await;
        let (me, row) = (signer(0xC2).federation_id().await, row(&bare));
        let got = p.engine.fetch_disclosures(&me, &row).await.expect("asked");
        let Fetched::Sealed(items) = got else {
            panic!("not sealed: {got:?}");
        };
        let from = p.pen.iss.clone();
        let take: Door = Box::new(move |e| {
            let (from, items) = (from.clone(), items.clone());
            Box::pin(async move { short(&e.put_sealed_disclosures(&from, &row, &items).await) })
        });
        let (known, has_row) = (all_of(&rows), puts(&[&bare]));
        cut(
            &format!("sealed words come{how}"),
            &files,
            &start,
            &[&known, &has_row],
            &take,
            &[],
        )
        .await
        .is(
            &[
                "store_planned_blob",
                "note_blob_received",
                "replace_at_rest_grant",
                "put_disclosure_seal",
            ],
            &[],
        );
    }
}

/// A contact's node answers a dial, and then its owner's rows come.
#[tokio::test]
async fn a_contact_answers() {
    let _one = ONE_AT_A_TIME.lock().await;
    use ciris_persist::federation::edition2::fixture_occurrence::{
        occurrence_bind_voices, BindOptions,
    };
    use ciris_persist::federation::edition2::fixture_switch as fixture;
    use ciris_persist::federation::types::{cohort_scope, owner_binding};
    let (contact, owner) = ("cuts-contact", "cuts-owner");
    let record = fixture::key_record(contact, &["node"]);
    let transport = sorted_map(vec![
        (t("reticulum_x25519_pubkey"), Value::Bytes(vec![7; 32])),
        (t("reticulum_ed25519_pubkey"), Value::Bytes(vec![8; 32])),
        (t("app_name"), t("ciris")),
        (t("aspects"), Value::Array(vec![t("node")])),
        (t("destination_hash"), Value::Bytes(vec![15; 16])),
    ]);
    let how = BindOptions {
        extra: vec![
            ("transport_destination", transport),
            ("transit_xwing_pubkey", Value::Bytes(vec![0x71; 1216])),
        ],
        head: Some(row(&record)),
        ..BindOptions::default()
    };
    let route = occurrence_bind_voices(contact, contact, contact, "server", &how).remove(0);
    let owner_record = fixture::key_record(owner, &["user"]);
    let family = "ownership:{relation}:{target_kind}:{version}";
    let family = ciris_verify_core::namespace_match::family_id(family);
    let payload = sorted_map(vec![
        (
            t("asserted_at"),
            Value::Uint(fixture::ms(chrono::Utc::now())),
        ),
        (t("author"), t(&fixture::kid(owner))),
        (t("dimension"), t(owner_binding::DIMENSION)),
        (t("delegation_purpose"), t(owner_binding::PURPOSE)),
        (t("scope"), Value::Array(vec![t("infra:serve")])),
        (t("cohort_scope"), t(cohort_scope::FEDERATION)),
    ]);
    let voice = |seed: &str| {
        ciris_verify_core::edition2::sign_row_statement(
            &fixture::signing_key(seed),
            &fixture::kid(seed),
            &fixture::kid(contact),
            "delegates_to",
            &family,
            &payload,
            vec![],
        )
        .expect("a voice")
    };
    let binding = [voice(owner), voice(contact)];
    let (of_contact, of_owner) = (fixture::kid(contact), fixture::kid(owner));
    let dialled = of_contact.clone();
    let answers: Door = Box::new(move |e| {
        let (dialled, record, route) = (dialled.clone(), record.clone(), route.clone());
        Box::pin(async move {
            let said = e.admit_pre_seal_answer(&dialled, &record, &route).await;
            format!("a route: {:?}", said.map(|s| s.route_held))
        })
    });
    let owned: Door = Box::new(move |e| {
        let (n, o) = (of_contact.clone(), of_owner.clone());
        let (record, binding) = (owner_record.clone(), binding.clone());
        Box::pin(async move {
            let said = e.admit_contact_owner_rows(&n, &o, &record, &binding).await;
            format!("the owner: {:?}", said.map(|s| s.owner_resolved))
        })
    });
    for (how, files) in both() {
        cut(
            &format!("a contact answers{how}"),
            &files,
            &node(0xC3, &[]),
            &[],
            &answers,
            &[],
        )
        .await
        .is(
            &[
                "put_edition2_statement",
                "upsert_edition2_key_projection",
                "put_edition2_statement",
            ],
            &[],
        );
    }
    for (how, files) in both() {
        cut(
            &format!("the contact's owner{how}"),
            &files,
            &node(0xC3, &[]),
            &[&answers],
            &owned,
            &[],
        )
        .await
        .is(
            &[
                "put_edition2_statement",
                "upsert_edition2_key_projection",
                "put_edition2_statement",
                "put_edition2_statement",
            ],
            &[],
        );
    }
}

/// The person's request that the device leaves, which `rows` added.
async fn request_to_leave(p: &Person, d: &Person, rows: &[Vec<u8>]) -> Vec<u8> {
    use ciris_persist::ask::produce::{evict_device, Eviction, GrantPlacement};
    let cites: Vec<[u8; 32]> = rows[..3].iter().map(|r| row(r).0).collect();
    let head = row(rows.last().expect("the add"));
    let ask = Eviction {
        placement: GrantPlacement::SelfScope,
        identity_key_id: &p.pen.iss,
        occurrence_key_id: &d.pen.iss,
        author: None,
        for_key_id: None,
        revoked_at_ms: 3000,
        effective_at_ms: 3000,
        head: &head.0,
        further_heads: &[],
        cites: &cites,
        trusted_through: &[],
        asserted_at_ms: 3000,
    };
    let ask = evict_device(&p.pen, &ask).expect("a request");
    p.engine.sign_draft(&ask).await.expect("signed")
}

/// The person of a device that was asked to leave says "I am here".
#[tokio::test]
async fn a_removal_request_is_answered() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (p, d) = (person(0xC4, M).await, person(0xC5, M).await);
    let rows = added(&p, &d, 600, None).await;
    let ask = request_to_leave(&p, &d, &rows).await;
    let request = row(&ask);
    let (known, asked) = (all_of(&rows), puts(&[&ask]));
    let me = d.pen.iss.clone();
    let answer: Door = Box::new(move |e| {
        let me = me.clone();
        Box::pin(async move {
            let before = e.may_sign_by_itself(&me).await;
            let said = e.acknowledge_removal_request(&request).await;
            let after = e.may_sign_by_itself(&me).await;
            format!("{} | {said:?} | {}", short(&before), short(&after))
        })
    });
    for (how, files) in both() {
        cut(
            &format!("a removal request is answered{how}"),
            &files,
            &node(0xC5, &[0xC5]),
            &[&known, &asked],
            &answer,
            &[],
        )
        .await
        .is(&["removal_ack_put"], &[]);
    }
}

/// A person signs in: their app and their agent are bound.
#[tokio::test]
async fn a_login() {
    let _one = ONE_AT_A_TIME.lock().await;
    use ciris_persist::engine::{SelfAtLoginInput, SelfAtLoginOccurrence};
    let (p, app) = (person(0xC6, M).await, person(0xC7, M).await);
    let mut agent = person(0xC8, M).await;
    // an agent's record has an end, so it begins now
    let from = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap() - 1000;
    let record = key_record_draft(&agent.key, &["agent"], from, None, None).expect("a draft");
    agent.record = agent.engine.sign_draft(&record).await.expect("signed");
    let occurrence = |of: &Person, class: &str, seed: u8| SelfAtLoginOccurrence {
        occurrence_key_id: of.pen.iss.clone(),
        occurrence_signer: Some(signer(seed)),
        device_class: class.into(),
        ..Default::default()
    };
    let input = SelfAtLoginInput {
        identity_key_id: p.pen.iss.clone(),
        identity_signer: Some(signer(0xC6)),
        app: occurrence(&app, "phone", 0xC7),
        agent: occurrence(&agent, "agent", 0xC8),
        bilateral_pair_id: "a pair".into(),
        delegation_scope: None,
    };
    let known = puts(&[&p.record, &app.record, &agent.record]);
    let owned: Door = {
        let (agent, owner) = (agent.pen.iss.clone(), p.pen.clone());
        Box::new(move |e| {
            let (agent, owner) = (agent.clone(), owner.clone());
            Box::pin(async move {
                use ciris_persist::ask::produce::BindingScope;
                let at = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
                let draft = e
                    .owner_binding_draft(
                        &agent,
                        &["infra:attest".to_owned()],
                        &owner.iss,
                        &hex::encode(owner.kid),
                        &BindingScope::Federation,
                        None,
                        at,
                    )
                    .await
                    .expect("a draft");
                for seed in [0xC6, 0xC8] {
                    let by = person(seed, M).await;
                    let draft = match seed {
                        0xC6 => draft.clone(),
                        _ => {
                            let first = person(0xC6, M).await.engine.sign_draft(&draft).await;
                            let first = first.expect("signed");
                            ciris_persist::ask::produce::further_voice(&first, &by.pen).unwrap()
                        }
                    };
                    let st = by.engine.sign_draft(&draft).await.expect("signed");
                    e.put_edition2_statement(&st, None).await.expect("held");
                }
                String::new()
            })
        })
    };
    let login: Door = Box::new(move |e| {
        let input = input.clone();
        Box::pin(async move {
            let said = e.self_at_login(input).await;
            let said = said.expect("a login, also after a cut");
            let bound = (
                said.occurrences_published.len(),
                said.occurrences_pending.len(),
            );
            assert_eq!(bound, (2, 0), "both are bound, whatever a cut left");
            "both are bound".into()
        })
    });
    for (how, files) in both() {
        cut(
            &format!("a login{how}"),
            &files,
            &node(0xC6, &[]),
            &[&known, &owned],
            &login,
            &[],
        )
        .await
        // a login states anew each time. What was half done stays beside it, one voice without the other
        .is(
            &[
                "put_edition2_statement",
                "put_edition2_statement",
                "put_edition2_statement",
                "put_edition2_statement",
            ],
            &[
                ("+1 identity:occurrence", "+4-3 identity:occurrence"),
                ("+2 identity:occurrence", "+4-2 identity:occurrence"),
                ("+3 identity:occurrence", "+4-1 identity:occurrence"),
            ],
        );
    }
}

/// A node that has no root of its own takes in the bundle that seats a serve node, and accepts it.
#[tokio::test]
async fn a_canonical_seat_is_added() {
    let _one = ONE_AT_A_TIME.lock().await;
    let package = |name: &str| {
        let of = "tests/vectors/genesis/humanity-accord-v1/package";
        let at = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(of);
        std::fs::read(at.join(name)).expect("the package")
    };
    let mut bundle: Vec<Vec<u8>> = (0..3)
        .map(|n| package(&format!("voice-{n}.cose")))
        .collect();
    for name in [
        "holder-record-0.cose",
        "holder-record-1.cose",
        "holder-record-2.cose",
        "seat-record-0.cose",
        "seat-binding-0.cose",
    ] {
        bundle.push(package(name));
    }
    let seat = ciris_persist::ask::rows::decode_statement(&package("seat-record-0.cose"));
    let seat = seat.expect("a record").sub;
    let node: Start = Box::new(|address| {
        Box::pin(async move {
            let engine = Engine::with_signer(signer(0xC9), &address).await;
            engine.expect("a node")
        })
    });
    let own: Door = Box::new(|e| {
        Box::pin(async move {
            let said = e.register_self_federation_key("node", None, None).await;
            short(&said.expect("its record"))
        })
    });
    let add: Door = Box::new(move |e| {
        let (seat, bundle) = (seat.clone(), bundle.clone());
        Box::pin(async move { short(&e.add_canonical(&seat, &bundle).await) })
    });
    for (how, files) in both() {
        cut(
            &format!("a canonical seat{how}"),
            &files,
            &node,
            &[&own],
            &add,
            &[],
        )
        .await
        .is(&["put_edition2_statement"], &[]);
    }
}

/// The clock of this process, so many days ahead.
fn days(ahead: i64) {
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::sync::OnceLock;
    struct Moved(AtomicI64);
    impl ciris_persist::host::clock::Clock for Moved {
        fn now(&self) -> chrono::DateTime<chrono::Utc> {
            chrono::Utc::now() + chrono::Duration::days(self.0.load(Ordering::SeqCst))
        }
        fn monotonic(&self) -> std::time::Duration {
            ciris_persist::host::clock::SystemClock.monotonic()
        }
    }
    static CLOCK: OnceLock<Arc<Moved>> = OnceLock::new();
    let clock = CLOCK.get_or_init(|| {
        let clock = Arc::new(Moved(AtomicI64::new(0)));
        ciris_persist::host::clock::install(clock.clone());
        clock
    });
    clock.0.store(ahead, Ordering::SeqCst);
}

/// Nobody defends a reported row, so its bytes are withheld when the window has closed, and deleted 30 days later.
#[tokio::test]
async fn the_members_remove_a_reported_row() {
    let _one = ONE_AT_A_TIME.lock().await;
    use ciris_persist::ask::moderation::{
        content_class_flag, members_action_tombstone, Flag, RoomAct,
    };
    use ciris_persist::ask::produce::{GroupKind, RoomVoice};
    use sha2::Digest as _;
    let a = person(0xCA, M).await;
    let b = person(0xCF, M).await;
    let (room, chat, head, founded) = chat_in_room(&a, &b, "THE-WORDS", 13).await;
    let flag = content_class_flag(
        &b.pen,
        &RoomAct {
            kind: GroupKind::Community,
            group: &founded.group,
            head: &head,
            voice: RoomVoice::Public,
            asserted_at_ms: 2600,
        },
        &Flag {
            after: &[],
            item: &row(&chat).0,
            author: &b.pen.iss,
            class: "reported",
        },
    )
    .expect("a flag");
    let flag = b.engine.sign_draft(&flag).await.expect("signed");
    let report = row(&flag);
    let group = ciris_persist::ask::seats::group_id32(&founded.group).expect("a group");
    let bytes = b"the reported bytes".to_vec();
    let sha: [u8; 32] = sha2::Sha256::digest(&bytes).into();
    let known = puts(&[&a.record, &b.record, &room, &chat, &flag]);
    let has: Door = Box::new(move |e| {
        let bytes = bytes.clone();
        Box::pin(async move {
            let ciris_persist::BackendDispatch::Ceg(ceg) = e.backend() else {
                panic!("not the CEG store");
            };
            use ciris_persist::store::Backend as _;
            let kept = ceg.store_trace_blob(&sha, bytes, "federation", None, "somebody");
            kept.await.expect("kept");
            String::new()
        })
    });
    let remove: Door = Box::new(move |e| {
        Box::pin(async move {
            let me = e.local_derived_key_id().await.expect("a key");
            let later = chrono::Utc::now() + chrono::Duration::days(3);
            let dir = e.federation_directory();
            let (dir, sha) = (dir.as_ref(), hex::encode(sha));
            let said = members_action_tombstone(dir, &group, &report, &sha, &me, later).await;
            short(&said)
        })
    });
    let close: Door = Box::new(move |e| {
        Box::pin(async move {
            days(40);
            let said = short(&e.purge_finalize(&report.hex()).await);
            days(0);
            said
        })
    });
    for (how, files) in both() {
        cut(
            &format!("a members' removal{how}"),
            &files,
            &node(0xCB, &[]),
            &[&known, &has],
            &remove,
            &[],
        )
        .await
        .is(&["purge_put_execution"], &[]);
    }
    for (how, files) in both() {
        cut(
            &format!("a members' removal is closed{how}"),
            &files,
            &node(0xCB, &[]),
            &[&known, &has, &remove],
            &close,
            &[],
        )
        .await
        .is(&["delete_blob", "purge_mark_finalized"], &[]);
    }
}

/// The list of a build's files, kept for a while, and taken away again.
#[tokio::test]
async fn the_cache_of_file_lists() {
    let _one = ONE_AT_A_TIME.lock().await;
    use ciris_persist::ask::produce::{
        file_manifest, further_voice, grant_acceptance, pipeline_grant, BindingScope, FileManifest,
        Pen,
    };
    use ciris_persist::federation::edition2::{fixture_genesis as fixture, genesis};
    use sha2::Digest as _;
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    genesis::add_test_attestation_root(fixture::mock_attestation_root_der());
    let rooted = |seed: u8| -> Start {
        Box::new(move |address| {
            Box::pin(async move {
                let engine = Engine::with_signer_test_genesis(signer(seed), &address).await;
                engine.expect("a node")
            })
        })
    };
    let now = || u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
    // the pipeline's node, with its owner, its grant and the owner's yes
    let pipeline = rooted(0xCC)(M.into()).await;
    let own = person(0xCC, M).await;
    let owner = person(0xCD, M).await;
    let me = own.pen.iss.clone();
    pipeline
        .register_self_federation_key("node", None, None)
        .await
        .expect("its record");
    puts(&[&owner.record])(&pipeline).await;
    let draft = pipeline
        .owner_binding_draft(
            &me,
            &["infra:attest".to_owned()],
            &owner.pen.iss,
            &hex::encode(owner.pen.kid),
            &BindingScope::Federation,
            None,
            now(),
        )
        .await
        .expect("a draft");
    let binding = owner.engine.sign_draft(&draft).await.expect("signed");
    let seated = pipeline.submit_owner_binding(&binding).await;
    assert!(seated.expect("submitted").is_seated());
    let dir = pipeline.federation_directory();
    let root = ciris_persist::ask::root::in_force(dir.as_ref(), None, None).await;
    let bundle = root.expect("a root").bundle.expect("one bundle").0;
    let holder = |seed| Pen {
        kid: fixture::kid_of(seed),
        iss: fixture::identity_ref_of(seed),
    };
    let sign = |seed, d: &ciris_persist::federation::edition2::emit::Draft| {
        d.assemble(fixture::test_key(seed).sign(&d.sig_structure).unwrap())
    };
    let grant = pipeline_grant(
        &holder(1),
        &me,
        &["infra:attest"],
        &["agent"],
        &bundle,
        now(),
    );
    let first = sign(1, &grant.expect("a grant"));
    let second = sign(2, &further_voice(&first, &holder(2)).expect("a voice"));
    puts(&[&first, &second])(&pipeline).await;
    let yes = grant_acceptance(&owner.pen, &me, &row(&first).0, &row(&binding).0, now());
    let yes = owner.engine.sign_draft(&yes.expect("a yes")).await.unwrap();
    pipeline.submit_voice(&yes).await.expect("the yes");
    let file = sorted_map(vec![
        (t("path"), t("bin/a")),
        (t("size"), Value::Uint(100)),
        (t("sha256"), Value::Bytes(vec![1; 32])),
    ]);
    let list = cde::encode(&sorted_map(vec![
        (t("format"), t("ciris-file-manifest/1")),
        (t("project"), t("agent")),
        (t("version"), t("3.0.2")),
        (t("target"), t("t-a")),
        (t("tool"), t("ciris-manifest-tool/23.6.0")),
        (t("files"), Value::Array(vec![file])),
    ]));
    let draft = file_manifest(
        &own.pen,
        &FileManifest {
            target: "t-a",
            project: "agent",
            version: "3.0.2",
            manifest_hash: &sha2::Sha256::digest(&list).into(),
            manifest_size: list.len() as u64,
            head: &bundle,
            stands_on: Some(&row(&yes).0),
            cites: &[],
            supersedes: None,
            asserted_at_ms: now(),
        },
    );
    let tree = pipeline.sign_draft(&draft.expect("a draft")).await.unwrap();
    pipeline.submit_voice(&tree).await.expect("the row");
    // another node that has all of these rows keeps the list
    let mut rows = held_by(&pipeline).await;
    rows.push(person(0xCE, M).await.record);
    let known = all_of(&rows);
    let tree = row(&tree);
    let keep: Door = Box::new(move |e| {
        let list = list.clone();
        Box::pin(async move { short(&e.put_file_tree_bytes(&tree, &list).await) })
    });
    let evict: Door =
        Box::new(|e| Box::pin(async move { short(&e.evict_file_tree_cache(0).await) }));
    for (how, files) in both() {
        cut(
            &format!("a file list is kept{how}"),
            &files,
            &rooted(0xCE),
            &[&known],
            &keep,
            &[],
        )
        .await
        .is(
            &[
                "store_planned_blob",
                "note_blob_received",
                "tree_cache_note",
                "put_edition2_statement",
            ],
            &[],
        );
    }
    for (how, files) in both() {
        cut(
            &format!("a file list is taken away{how}"),
            &files,
            &rooted(0xCE),
            &[&known, &keep],
            &evict,
            &[],
        )
        .await
        // the line in the list of the cache stays. Nobody counts it while the bytes are not there
        .is(
            &["put_edition2_statement", "delete_blob", "tree_cache_forget"],
            &[(
                "-1 BLOB, -1 BLOBS_RECEIVED, -1 BLOB_ROOM, +1 custody:.kind, -1 piece",
                "+1 TREE_CACHE",
            )],
        );
    }
}

/// While a device waits for its person's answer it holds back what it would sign: here the grant of a new note's key.
#[tokio::test]
async fn what_was_held_back_comes_with_the_answer() {
    let _one = ONE_AT_A_TIME.lock().await;
    for (how, files) in both() {
        let p = person(0xD1, M).await;
        let place = Named::new(&files);
        let d = person(0xD2, &place.address()).await;
        let rows = added(&p, &d, 600, Some(&kem_of(&d.engine).await)).await;
        drop(d);
        let d = person(0xD2, M).await;
        let ask = request_to_leave(&p, &d, &rows).await;
        let request = row(&ask);
        let (_, shown) = note(&p, "a note while it waits", 3500).await;
        let (known, asked, has_note) = (all_of(&rows), puts(&[&ask]), puts(&[&shown]));
        let answer: Door = Box::new(move |e| {
            Box::pin(async move { format!("{:?}", e.acknowledge_removal_request(&request).await) })
        });
        let again: Door =
            Box::new(|e| Box::pin(async move { short(&e.regrant_content(None).await) }));
        cut(
            &format!("the answer, and what was held back{how}"),
            &files,
            &node(0xD2, &[0xD2]),
            &[&known, &asked, &has_note],
            &answer,
            &[("the host's sweep of the grants", &again)],
        )
        .await
        // what is held back is in memory only, and no start knows of it
        .is(
            &["removal_ack_put", "put_edition2_statement"],
            &[
                ("before", "-1 key_grant:.axis"),
                ("+1 REMOVAL_ACKS", "-1 key_grant:.axis"),
            ],
        );
    }
}

/// The keys a device makes for itself. Where the old ones are lost it makes new ones, and a cut makes no second.
#[tokio::test]
async fn the_keys_of_a_device_are_made() {
    let _one = ONE_AT_A_TIME.lock().await;
    let ask: Door = Box::new(|e| {
        Box::pin(async move {
            let (first, second) = (kem_of(e).await, kem_of(e).await);
            assert_eq!(first, second, "one pair");
            String::new()
        })
    });
    for (how, files) in both() {
        cut(
            &format!("the keys are made{how}"),
            &files,
            &node(0xD3, &[]),
            &[],
            &ask,
            &[],
        )
        .await
        .is(
            &[
                "load_or_init_content_master_row",
                "load_or_init_content_kem_identity",
            ],
            &[],
        );
    }
}

/// What an open says: whether it lost facts, and all that it serves, or why it cannot say it.
async fn opened(disk: &ceg_store::sim::Disk) -> (bool, Result<Look, String>) {
    let place = Named::new(&SimFiles::from_disk(disk.clone(), false));
    let ceg = ciris_persist::store::ceg::CegBackend::open(place.0.clone()).await;
    let ceg = ceg.expect("it opens");
    (!ceg.for_tests().absence_is_sure(), ceg.everything())
}

/// The open that finds the loss, cut behind each of its operations. A bit is wrong in the log of this device's own facts and
/// the index is gone, so nobody knows whose record it was. **No cut makes the store say that nothing is lost**, and it
/// serves the same as without a cut.
#[tokio::test]
async fn the_open_that_finds_the_loss() {
    use ceg_store::sim::Rng;
    use ciris_persist::store::ceg::CegBackend;
    let _one = ONE_AT_A_TIME.lock().await;
    let p = person(0xD3, M).await;
    let (_, shown) = note(&p, "a note from before", 500).await;
    let files = new_disk();
    let place = Named::new(&files);
    let engine = node(0xD3, &[])(place.address()).await;
    puts(&[&p.record, &shown])(&engine).await;
    kem_of(&engine).await;
    drop((engine, place));
    let mut whole = files.disk();
    whole.0.remove("index").expect("an index");
    assert!(!opened(&whole).await.0, "the index alone loses nothing");
    let own = whole.0.get("own-00000001").expect("the facts").len();
    let (mut lost, mut cuts) = (0, 0);
    for at in (40..own).step_by(331) {
        let files = SimFiles::from_disk(whole.clone(), false);
        assert!(files.damage("own-00000001", at as u64, 3));
        let damaged = files.disk();
        let files = SimFiles::from_disk(damaged, true).deletes_are_safe();
        let place = Named::new(&files);
        drop(CegBackend::open(place.0.clone()).await.expect("it opens"));
        let after = opened(&files.disk()).await;
        lost += usize::from(after.0);
        let record = files.record();
        for operation in 0..=files.operations() as usize {
            for variant in 0..6 {
                let mut rng = Rng(variant << 32 | operation as u64);
                let disk = record.disk(operation, variant, &mut rng);
                let now = opened(&disk).await;
                assert_eq!(now.0, after.0, "at {at}, cut at {operation}: lost or not");
                assert!(
                    now.1 == after.1,
                    "at {at}, cut at {operation}: it serves something else"
                );
                cuts += 1;
            }
        }
    }
    println!("{lost} places where facts were lost, {cuts} cuts");
    assert!(lost > 2, "{lost}");
}
