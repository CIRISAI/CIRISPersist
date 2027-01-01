//! The power goes while the doors are under way that `ceg_door_cuts.rs`, `ceg_more_cuts.rs` and `ceg_agent_cuts.rs` leave out
//! (CIRISPersist#1389, `design/ceg-store/step2/CUTS.md`). Each is cut on a store where all is well, and on one that **lost records
//! of its own**: it goes on serving, so its doors must come to their end too.
#![cfg(all(feature = "ceg-under-test", feature = "test-anchor"))]

#[path = "common/cut_scene.rs"]
mod cut_scene;
#[path = "common/door_cuts.rs"]
mod door_cuts;
#[path = "common/erase_scene.rs"]
#[allow(unused_imports)]
mod erase_scene;
#[path = "common/file_scene.rs"]
mod file_scene;

use ceg_store::sim::SimFiles;
use ciris_persist::federation::edition2::emit::{key_record_draft, sorted_map};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use cut_scene::*;
use door_cuts::*;
use erase_scene::*;
use std::rc::Rc;
use std::sync::Arc;

/// `has_blob` takes away a file that a tombstone names and no record. Where records were lost it leaves it, so it writes nothing.
fn as_on<'a>(how: &str, writes: &[&'a str]) -> Vec<&'a str> {
    let there = |w: &&str| how.is_empty() || *w != "has_blob";
    writes.iter().copied().filter(there).collect()
}

/// One test moves the clock of the process.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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
    for (how, files) in both().await {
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
    for (how, files) in both().await {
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
    for (how, files) in both().await {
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
    for (how, files) in both().await {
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
    for (how, files) in both().await {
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
    for (how, files) in both().await {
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
    for (how, files) in both().await {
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
    use ciris_persist::ask::produce::{
        content_row, found_room, further_voice, ContentFacts, Founder, Founding, GroupKind,
        RoomVoice,
    };
    // the one who reports is a member, or it is no matter of the room
    let (a, b) = (person(0xCA, M).await, person(0xCF, M).await);
    let founder = |p: &Person| Founder {
        key: p.pen.iss.clone(),
        role: None,
    };
    let founded = Founding {
        kind: GroupKind::Community,
        name: "a room of two",
        founders: &[founder(&a), founder(&b)],
        duty_holders: &[("moderate", &[&a.pen.iss])],
        consensus_protocol: "majority",
        founded_at_ms: 1000,
        nonce: &[13; 32],
        membership: None,
        cites: &[],
        voice: None,
    };
    let founded = found_room(&a.pen, &founded).expect("a room");
    let room = a.engine.sign_draft(&founded.draft).await.expect("signed");
    let too = further_voice(&room, &b.pen).expect("the other founder's voice");
    let too = b.engine.sign_draft(&too).await.expect("signed");
    let head = row(&room).0;
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &founded.group,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: 2000,
    };
    let words = Value::Map(vec![(
        Value::Text("text".into()),
        Value::Text("THE-WORDS".into()),
    )]);
    let chat = content_row(&a.pen, "chat:message:v1", &words, &facts).expect("a chat");
    let chat = a.engine.sign_blind_draft(&chat).await.expect("signed");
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
            author: &a.pen.iss,
            class: "reported",
        },
    )
    .expect("a flag");
    let flag = b.engine.sign_draft(&flag).await.expect("signed");
    let report = row(&flag);
    let group = ciris_persist::ask::seats::group_id32(&founded.group).expect("a group");
    let known = puts(&[&a.record, &b.record, &room, &too, &chat, &flag]);
    let remove: Door = Box::new(move |e| {
        Box::pin(async move {
            // its window is closed on the host's clock, or its mark does not hold
            days(3);
            let me = e.local_derived_key_id().await.expect("a key");
            let later = ciris_persist::host::clock::now();
            let dir = e.federation_directory();
            let said = members_action_tombstone(dir.as_ref(), &group, &report, &me, later).await;
            days(0);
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
    for (how, files) in both().await {
        cut(
            &format!("a members' removal{how}"),
            &files,
            &node(0xCB, &[]),
            &[&known],
            &remove,
            &[],
        )
        .await
        .is(&["purge_put_execution"], &[]);
    }
    let sweep: Door = Box::new(move |e| {
        Box::pin(async move {
            days(40);
            let said = e.takedown_sweep().await.map(|_| ());
            days(0);
            format!("{said:?}")
        })
    });
    for (how, files) in both().await {
        let found = cut(
            &format!("a members' removal is closed{how}"),
            &files,
            &node(0xCB, &[]),
            &[&known, &remove],
            &close,
            &[("the sweep", &sweep)],
        )
        .await;
        // the first is the record that the host asked and was let
        let writes = [
            "purge_tombstones_of",
            "delete_blob",
            "has_blob",
            "purge_mark_finalized",
        ];
        found.is(&as_on(how, &writes), &[]);
        found.is_ended_once_begun("the sweep");
    }
}

/// A clock that goes a fiftieth as fast and passes no full minute in the first 100 seconds. The cache notes the minute in which a list was
/// served, and a cut run is compared with a whole one: with the system's clock the two differ whenever a minute ends between them.
struct WithinAMinute(chrono::DateTime<chrono::Utc>, std::time::Instant);

impl WithinAMinute {
    fn begin() -> Self {
        use chrono::Timelike as _;
        let now = chrono::Utc::now();
        let back = if now.second() >= 57 { 3 } else { 0 };
        let start = now - chrono::Duration::seconds(back);
        Self(start, std::time::Instant::now())
    }
}

impl ciris_persist::host::clock::Clock for WithinAMinute {
    fn now(&self) -> chrono::DateTime<chrono::Utc> {
        self.0 + self.1.elapsed() / 50
    }

    fn monotonic(&self) -> std::time::Duration {
        self.1.elapsed()
    }
}

/// The clock that was there before again, also if the test ends early: another test of this process may have set its own.
struct ClockBack(Option<Arc<dyn ciris_persist::host::clock::Clock>>);

impl Drop for ClockBack {
    fn drop(&mut self) {
        match self.0.take() {
            Some(before) => ciris_persist::host::clock::install(before),
            None => ciris_persist::host::clock::uninstall(),
        };
    }
}

/// The list of a build's files, kept for a while, and taken away again.
#[tokio::test]
async fn the_cache_of_file_lists() {
    let _one = ONE_AT_A_TIME.lock().await;
    let _back = ClockBack(ciris_persist::host::clock::install(Arc::new(
        WithinAMinute::begin(),
    )));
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
    let now = || u64::try_from(ciris_persist::host::clock::now().timestamp_millis()).unwrap();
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
    for (how, files) in both().await {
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
    for (how, files) in both().await {
        let taken = cut(
            &format!("a file list is taken away{how}"),
            &files,
            &rooted(0xCE),
            &[&known, &keep],
            &evict,
            &[],
        )
        .await;
        taken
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
    for (how, files) in both().await {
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

/// The keys a device makes for itself, where it never had any. A cut makes no second.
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
    let node = node(0xD3, &[]);
    cut("the keys are made", &new_disk(), &node, &[], &ask, &[])
        .await
        .is(
            &[
                "load_or_init_content_master_row",
                "load_or_init_content_kem_identity",
            ],
            &[],
        );
}

/// What an open says: whether it lost facts, and all that it serves, or why it cannot say it.
async fn opened(disk: &ceg_store::sim::Disk) -> (bool, Result<Look, String>) {
    use ciris_persist::store::ceg::CegBackend;
    let place = Named::new(&SimFiles::from_disk(disk.clone(), false));
    let ceg = CegBackend::open(place.0.clone()).await.expect("it opens");
    let lost = !ceg.for_tests().absence_is_sure();
    drop(ceg);
    // the note of the loss (`LOST_AFTER` in `erase.rs`) goes to the disk with the next change, or at the end as here
    let ceg = CegBackend::open(place.0.clone()).await.expect("it opens");
    (lost, ceg.everything())
}

/// The note of the loss (`LOST_AFTER` in `erase.rs`) says where the store was and how many losses it had counted. An open that is cut under this can count
/// the same loss once more. That holds back more and never less, so the count is taken out here and looked at by itself.
fn without_the_count(look: Result<Look, String>) -> (Result<Look, String>, u64) {
    // where a read answers with the damage there is no list
    let Ok(mut look) = look else {
        return (look, 0);
    };
    let is_note = |l: &String| l.starts_with("fact PURGE_NOTICES 6c6f7374 ");
    let mut counts = look.iter_mut().filter(|l| is_note(l)).map(|line| {
        let count = line.split_off(line.len() - 16);
        u64::from_str_radix(&count, 16).expect("a number")
    });
    let count = counts.next().unwrap_or(0);
    assert!(counts.next().is_none(), "one note");
    drop(counts);
    (Ok(look), count)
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
    let (mut lost, mut cuts, mut places, mut more) = (0, 0, 0, 0);
    for at in (40..own).step_by(331) {
        let files = SimFiles::from_disk(whole.clone(), false);
        assert!(files.damage("own-00000001", at as u64, 3));
        let damaged = files.disk();
        let files = SimFiles::from_disk(damaged, true).deletes_are_safe();
        let place = Named::new(&files);
        drop(CegBackend::open(place.0.clone()).await.expect("it opens"));
        let left = files.disk();
        let after = opened(&left).await;
        lost += usize::from(after.0);
        places += 1;
        let record = files.record();
        for operation in 0..=files.operations() as usize {
            for variant in 0..6 {
                let mut rng = Rng(ciris_persist::store::ceg::shifted(
                    variant << 32 | operation as u64,
                ));
                let disk = record.disk(operation, variant, &mut rng);
                cuts += usize::from(disk.0 != left.0);
                let now = opened(&disk).await;
                assert_eq!(now.0, after.0, "at {at}, cut at {operation}: lost or not");
                let (now, times) = without_the_count(now.1);
                let (after, at_least) = without_the_count(after.1.clone());
                assert!(
                    now == after,
                    "at {at}, cut at {operation}: it serves something else"
                );
                assert!(times >= at_least, "at {at}, cut at {operation}: {times}");
                more += usize::from(times > at_least);
            }
        }
    }
    println!("{lost} places where facts were lost, {cuts} cuts, {more} counted a loss once more");
    assert!(lost > 2, "{lost}");
    assert!(
        places >= 20 && cuts >= 10_000,
        "{places} places, {cuts} cuts"
    );
}

/// How many things of these kinds a node holds.
fn everything_of(e: &Engine, kinds: &[&str]) -> usize {
    let all = everything(e);
    all.iter().filter(|l| kinds.contains(&&*kind(l))).count()
}

/// Bytes that come in steps, by the door for a transport: a whole file, and a chunk that the file has at two places.
#[tokio::test]
async fn bytes_come_in_steps() {
    use ciris_persist::engine::piece_doors::Begun;
    let _one = ONE_AT_A_TIME.lock().await;
    let a = person(0xF1, M).await;
    let take = |id: RowId, blob: Vec<u8>| -> Door {
        Box::new(move |e| {
            let blob = blob.clone();
            Box::pin(async move {
                use sha2::Digest as _;
                let sha: [u8; 32] = sha2::Sha256::digest(&blob).into();
                match e.begin_blob(&id, &sha, blob.len() as u64).await {
                    Ok(Begun::Receiver(mut r)) => {
                        for part in blob.chunks(7000) {
                            let _ = r.write(part).await.expect("taken");
                        }
                        format!("received: {}", short(&r.finish().await))
                    }
                    other => format!("begun: {}", short(&other)),
                }
            })
        })
    };
    let bytes: Vec<u8> = b"THE-FILE ".iter().copied().cycle().take(18_000).collect();
    let small = file_scene::file(&a, &bytes, false).await;
    let small_known = all_of(&small.known);
    // the same 20,000 bytes twice, so one chunk is at two places
    let one: Vec<u8> = (0..5_000u32)
        .flat_map(|n| n.wrapping_mul(2_654_435_761).to_le_bytes())
        .collect();
    let big = file_scene::file(&a, &[one.clone(), one].concat(), true).await;
    let big_known = all_of(&big.known);
    assert_eq!(
        big.plan.chunks[0], big.plan.chunks[1],
        "one chunk, two places"
    );
    let (id, plan, sth) = (big.id, big.plan.clone(), big.sth.clone());
    let manifest: Door = Box::new(move |e| {
        let (plan, sth) = (plan.clone(), sth.clone());
        Box::pin(async move { short(&e.put_file_manifest(&id, &plan.manifest, &sth).await) })
    });
    let (whole, chunk) = (
        take(small.id, bytes),
        take(big.id, big.plan.chunks[0].to_vec()),
    );
    for (how, files) in both().await {
        cut(
            &format!("a file in steps{how}"),
            &files,
            &node(0xF3, &[]),
            &[&small_known],
            &whole,
            &[],
        )
        .await
        .is(&["store_planned_blob", "note_blob_received"], &[]);
    }
    for (how, files) in both().await {
        cut(
            &format!("a chunk in steps{how}"),
            &files,
            &node(0xF3, &[]),
            &[&big_known, &manifest],
            &chunk,
            &[],
        )
        .await
        .is(
            &["store_planned_chunk_batch", "store_planned_chunk_batch"],
            &[],
        );
    }
}

/// While the bytes come their row is withdrawn; and two receivers bring the same chunk.
#[tokio::test]
async fn something_happens_while_bytes_come() {
    use ciris_persist::engine::piece_doors::Begun;
    use file_scene::{comes_while, nothing};
    let _one = ONE_AT_A_TIME.lock().await;
    let a = person(0xF1, M).await;
    let bytes: Vec<u8> = b"THE-FILE ".iter().copied().cycle().take(18_000).collect();
    let small = file_scene::file(&a, &bytes, false).await;
    let one: Vec<u8> = (0..5_000u32)
        .flat_map(|n| n.wrapping_mul(2_654_435_761).to_le_bytes())
        .collect();
    let big = file_scene::file(&a, &[one.clone(), one.clone()].concat(), true).await;
    let (id, plan, sth) = (big.id, big.plan.clone(), big.sth.clone());
    let manifest: Door = Box::new(move |e| {
        let (plan, sth) = (plan.clone(), sth.clone());
        Box::pin(async move { short(&e.put_file_manifest(&id, &plan.manifest, &sth).await) })
    });
    let (small_known, big_known) = (all_of(&small.known), all_of(&big.known));
    // whoever sends the bytes once more: they are kept only where the withdrawal is not held
    let once_more = |id: RowId, blob: Vec<u8>, withdrawn: &[u8]| -> Door {
        use sha2::Digest as _;
        let sha: [u8; 32] = sha2::Sha256::digest(&blob).into();
        let (again, withdrawal) = (Rc::new(comes_while(id, blob, nothing())), row(withdrawn));
        Box::new(move |e| {
            let again = again.clone();
            Box::pin(async move {
                let said = again(e).await;
                let dir = e.federation_directory();
                let gone = dir.edition2_voices(&withdrawal).await.expect("asked");
                let held = e.has_blobs(&[sha]).await.expect("asked")[0];
                assert_eq!(held, gone.is_empty(), "{said}");
                said
            })
        })
    };
    let the_bytes = bytes.clone();
    let small_again = once_more(small.id, bytes.clone(), &small.withdrawn);
    let big_again = once_more(big.id, one.clone(), &big.withdrawn);
    let no_small = comes_while(small.id, bytes, puts(&[&small.withdrawn]));
    let no_big = comes_while(big.id, one.clone(), puts(&[&big.withdrawn]));
    for (how, files) in both().await {
        cut(
            &format!("a file is withdrawn while it comes{how}"),
            &files,
            &node(0xF3, &[]),
            &[&small_known],
            &no_small,
            &[("the bytes again", &small_again)],
        )
        .await
        .is(
            &as_on(
                how,
                &[
                    "put_edition2_statement",
                    "put_erasure_execution",
                    "has_blob",
                    "store_planned_blob",
                    "note_blob_received",
                    "delete_blob",
                ],
            ),
            &[],
        );
    }
    for (how, files) in both().await {
        cut(
            &format!("a file in chunks is withdrawn while one comes{how}"),
            &files,
            &node(0xF3, &[]),
            &[&big_known, &manifest],
            &no_big,
            &[("the bytes again", &big_again)],
        )
        .await
        .is(
            &as_on(
                how,
                &[
                    "put_edition2_statement",
                    "delete_blob",
                    "put_erasure_execution",
                    "has_blob",
                ],
            ),
            &[],
        );
    }
    // the end of the door stores the bytes first and then sees the withdrawal, so a cut can leave them. Until the host says its
    // keys they lie there: no peer is given them, and the node itself reads them
    let node_of_nobody = bare_node(0xF3)(M.into()).await;
    all_of(&small.known)(&node_of_nobody).await;
    let sha: [u8; 32] = sha2::Digest::finalize(sha2::Digest::chain_update(
        <sha2::Sha256 as sha2::Digest>::new(),
        &the_bytes,
    ))
    .into();
    let kept = node_of_nobody.put_file_bytes(&small.id, &the_bytes).await;
    kept.expect("kept");
    let dir = node_of_nobody.federation_directory();
    use ciris_persist::ask::blobs::MayServe;
    let may = || ciris_persist::ask::blobs::may_serve(dir.as_ref(), &a.pen.iss, &small.id, &sha);
    assert_eq!(may().await.expect("asked"), MayServe::Yes);
    held_only(std::slice::from_ref(&small.withdrawn))(&node_of_nobody).await;
    assert_eq!(may().await.expect("asked"), MayServe::No);
    let own = node_of_nobody.file_bytes(&sha).await.expect("asked");
    assert!(own.is_some());
    let twice: Door = Box::new(move |e| {
        let one = one.clone();
        Box::pin(async move {
            use sha2::Digest as _;
            let sha: [u8; 32] = sha2::Sha256::digest(&one).into();
            let mut said = vec![];
            let mut receivers = vec![];
            for _ in 0..2 {
                match e
                    .begin_blob(&id, &sha, one.len() as u64)
                    .await
                    .expect("asked")
                {
                    Begun::Receiver(mut r) => {
                        let _ = r.write(&one).await.expect("taken");
                        receivers.push(r);
                    }
                    other => said.push(short(&other)),
                }
            }
            for r in receivers {
                let end = r.finish().await.expect("kept");
                assert!(end.held(), "{end:?}");
                said.push(short(&end).chars().take(40).collect());
            }
            let places = [e.file_chunk(&id, 0).await, e.file_chunk(&id, 1).await];
            for place in places {
                assert_eq!(place.expect("asked"), Some(one.clone()), "no place is lost");
            }
            assert_eq!(everything_of(e, &["piece"]), 2, "the list and one copy");
            said.join(" | ")
        })
    });
    for (how, files) in both().await {
        cut(
            &format!("two bring the same chunk{how}"),
            &files,
            &node(0xF3, &[]),
            &[&big_known, &manifest],
            &twice,
            &[],
        )
        .await
        .is(
            &["store_planned_chunk_batch", "store_planned_chunk_batch"],
            &[],
        );
    }
}

/// The hidden words of a row that is held without them come from a peer: a room's, which lie open here, and a person's own,
/// which are sealed.
#[tokio::test]
async fn hidden_words_come_from_a_peer() {
    use ciris_persist::federation::erasable;
    let _one = ONE_AT_A_TIME.lock().await;
    let p = person(0xC1, M).await;
    let (room, chat, _, _) = chat_in_room(&p, &p, "THE-WORDS", 13).await;
    let (_, note) = note(&p, "only my devices read it", 500).await;
    let give = |shown: &[u8], text: &'static str| -> (Vec<u8>, Door) {
        let (bare, set) = erasable::split(shown).expect("hidden words");
        let (from, row) = (p.pen.iss.clone(), row(shown));
        let door: Door = Box::new(move |e| {
            let (from, set) = (from.clone(), set.clone());
            Box::pin(async move {
                let said = e.put_disclosures(&from, &row, &set).await;
                let shown = e.row_payload_opened(&row).await.expect("asked");
                let words = format!("{:?}", shown.expect("the row"));
                assert!(
                    words.contains(text),
                    "whatever a cut left, the words are read"
                );
                short(&said)
            })
        });
        (bare, door)
    };
    let ((bare_chat, words), (bare_note, own)) = (
        give(&chat, "THE-WORDS"),
        give(&note, "only my devices read it"),
    );
    let in_room = puts(&[&p.record, &room, &bare_chat]);
    let at_home = puts(&[&p.record, &bare_note]);
    for (how, files) in both().await {
        cut(
            &format!("a room's words{how}"),
            &files,
            &node(0xF2, &[]),
            &[&in_room],
            &words,
            &[],
        )
        .await
        .is(&["store_planned_blob", "note_blob_received"], &[]);
    }
    for (how, files) in both().await {
        let mut writes = vec![
            "store_planned_blob",
            "note_blob_received",
            "load_or_init_content_master_row",
            "put_disclosure_seal",
        ];
        let mut halves = vec![("+1 BLOB, +1 piece", "+1 BLOB, +1-1 BLOBS_RECEIVED, +1-1 BLOB_GRANT, +1-1 CONTENT_MASTER, +1-1 SEAL, +1-1 SEAL_AT, +1 piece"), ("+1 BLOB, +1 BLOBS_RECEIVED, +1 piece", "+1 BLOB, +1 BLOBS_RECEIVED, +1-1 BLOB_GRANT, +1-1 CONTENT_MASTER, +1-1 SEAL, +1-1 SEAL_AT, +1 piece"), ("+1 BLOB, +1 BLOBS_RECEIVED, +1 CONTENT_MASTER, +1 piece", "+1 BLOB, +1 BLOBS_RECEIVED, +1-1 BLOB_GRANT, +1-1 SEAL, +1-1 SEAL_AT, +1 piece")];
        if !how.is_empty() {
            // the host has ordered the keys here
            writes.remove(2);
            halves.pop();
            // here a piece without a fact is kept, for it may be the only copy of something that was lost
            halves.insert(0, ("+1 piece", "+1-1 BLOB, +1-1 BLOBS_RECEIVED, +1-1 BLOB_GRANT, +1-1 CONTENT_MASTER, +1-1 SEAL, +1-1 SEAL_AT, +1 piece"));
        }
        // where the host ordered it, the key is there before
        let without = |s: &str| s.replace("+1-1 CONTENT_MASTER, ", "");
        let ends: Vec<String> = halves
            .iter()
            .map(|(_, end)| {
                if how.is_empty() {
                    (*end).to_owned()
                } else {
                    without(end)
                }
            })
            .collect();
        let halves: Vec<(&str, &str)> = halves
            .iter()
            .zip(&ends)
            .map(|(h, end)| (h.0, &**end))
            .collect();
        cut_drawing(
            &format!("a person's own words{how}"),
            &files,
            &node(0xC1, &[]),
            &[&at_home],
            &own,
            &[],
            &["BLOB", "BLOBS_RECEIVED", "SEAL", "SEAL_AT", "piece"],
        )
        .await
        // sealed bytes stay whose key was never written down: nobody can open them
        .is(&writes, &halves);
    }
}

/// A withdrawal is held, and what it withdraws is still here: each door that ends that by itself, and the two sweeps.
#[tokio::test]
async fn a_withdrawal_is_carried_out_late() {
    let _one = ONE_AT_A_TIME.lock().await;
    let a = person(0xF1, M).await;
    let bytes: Vec<u8> = b"THE-FILE ".iter().copied().cycle().take(18_000).collect();
    let small = file_scene::file(&a, &bytes, false).await;
    let small_known = all_of(&small.known);
    let many: Vec<u8> = (0..15_000u32)
        .flat_map(|n| n.wrapping_mul(2_654_435_761).to_le_bytes())
        .collect();
    let big = file_scene::file(&a, &many, true).await;
    let big_known = all_of(&big.known);
    let (room, chat, head, _) = chat_in_room(&a, &a, "THE-WORDS", 13).await;
    let no_chat = withdraw_chat(&a, &chat, &head).await;
    let id = small.id;
    let put_small: Door = Box::new(move |e| {
        let bytes = bytes.clone();
        Box::pin(async move { short(&e.put_file_bytes(&id, &bytes).await.expect("kept")) })
    });
    let (id, plan, sth) = (big.id, big.plan.clone(), big.sth.clone());
    let put_big: Door = Box::new(move |e| {
        let (plan, sth) = (plan.clone(), sth.clone());
        Box::pin(async move {
            e.put_file_manifest(&id, &plan.manifest, &sth)
                .await
                .expect("kept");
            for (n, c) in plan.chunks.iter().enumerate() {
                e.put_file_chunk(&id, n as u64, c).await.expect("kept");
            }
            String::new()
        })
    });
    let words = puts(&[&room, &chat]);
    // as a host: it says which keys are its own, and that runs the sweep
    let keys: Door = Box::new(|e| {
        Box::pin(async move { short(&e.set_local_device_keys(Default::default()).await.is_ok()) })
    });
    let nothing_left: Door = Box::new(|e| {
        Box::pin(async move {
            let done = e.set_local_device_keys(Default::default()).await;
            done.expect("the keys");
            let bytes = everything_of(e, &["piece", "BLOB"]);
            assert_eq!(bytes, 0, "whatever a cut left, the bytes are gone");
            String::new()
        })
    });
    let sweep: Door = Box::new(|e| Box::pin(async move { short(&e.withdrawal_sweep().await) }));
    let small_id = small.id;
    let cut_small: Door = Box::new(move |e| {
        Box::pin(async move {
            use ciris_persist::ask::own_copy::with_device_keys;
            let me = e.local_derived_key_id().await.expect("a key");
            let cut = e.cut_withdrawn_file_blob(&small_id, &me);
            short(&with_device_keys(Some(Default::default()), cut).await)
        })
    });
    let big_id = big.id;
    let cut_big: Door = Box::new(move |e| {
        Box::pin(async move { short(&e.cut_withdrawn_file_chunks(&big_id).await) })
    });
    let (no_small, no_big) = (
        held_only(std::slice::from_ref(&small.withdrawn)),
        held_only(std::slice::from_ref(&big.withdrawn)),
    );
    let no_all = held_only(&[small.withdrawn.clone(), big.withdrawn.clone(), no_chat]);
    let all: [&Door; 6] = [
        &small_known,
        &big_known,
        &words,
        &put_small,
        &put_big,
        &keys,
    ];
    let everything = [&all[..], &[&no_all]].concat();
    for (how, files) in both().await {
        cut(
            &format!("a file is cut late{how}"),
            &files,
            &bare_node(0xF3),
            &[&small_known, &put_small, &keys, &no_small],
            &cut_small,
            &[("the keys", &keys)],
        )
        .await
        .is(&["delete_blob"], &[]);
    }
    for (how, files) in both().await {
        cut(
            &format!("a file in chunks is cut late{how}"),
            &files,
            &bare_node(0xF3),
            &[&big_known, &put_big, &keys, &no_big],
            &cut_big,
            &[("the keys", &nothing_left)],
        )
        .await
        // not as after the door, for the door knows no keys after a start, and the start's sweep also writes down what it cut
        .is(
            &["delete_blob", "delete_blob", "delete_blob", "delete_blob"],
            &[
                ("before", "+4 BLOB, +4 piece"),
                ("-1 BLOB, -1 piece", "+3 BLOB, +3 piece"),
                ("-2 BLOB, -2 piece", "+2 BLOB, +2 piece"),
                ("-3 BLOB, -3 piece", "+1 BLOB, +1 piece"),
            ],
        );
    }
    for (how, files) in both().await {
        cut(
            &format!("the sweep of withdrawals{how}"),
            &files,
            &bare_node(0xF3),
            &everything,
            &sweep,
            &[("the keys", &keys)],
        )
        .await
        .in_any_order()
        .is(
            &as_on(
                how,
                &[
                    "delete_blob",
                    "delete_blob",
                    "delete_blob",
                    "delete_blob",
                    "delete_blob",
                    "delete_blob",
                    "has_blob",
                    "has_blob",
                    "put_erasure_execution",
                    "put_erasure_execution",
                    "put_erasure_execution",
                ],
            ),
            &[],
        );
    }
    for (how, files) in both().await {
        cut(
            &format!("the host says its keys{how}"),
            &files,
            &bare_node(0xF3),
            &everything,
            &keys,
            &[("the sweep", &sweep)],
        )
        .await
        .in_any_order()
        .is(
            &as_on(
                how,
                &[
                    "delete_blob",
                    "delete_blob",
                    "delete_blob",
                    "delete_blob",
                    "delete_blob",
                    "delete_blob",
                    "has_blob",
                    "has_blob",
                    "put_erasure_execution",
                    "put_erasure_execution",
                    "put_erasure_execution",
                ],
            ),
            &[],
        );
    }
}

/// A device is on the list and holds no key of the two notes that were there before: the three sweeps that give it them.
#[tokio::test]
async fn the_keys_are_given_late() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (p, d) = (person(0xC1, M).await, person(0xC2, M).await);
    let (_, one) = note(&p, "the first note", 500).await;
    let (_, two) = note(&p, "the second note", 501).await;
    let rows = added(&p, &d, 600, Some(&kem_of(&d.engine).await)).await;
    let (last, first) = rows.split_last().expect("rows");
    let (known, notes) = (all_of(first), puts(&[&one, &two]));
    let on_the_list = held_only(std::slice::from_ref(last));
    let all: Door = Box::new(|e| {
        Box::pin(async move { short(&e.regrant_content(None).await.map(|r| r.granted.len())) })
    });
    let me = d.pen.iss.clone();
    let to_one: Door = Box::new(move |e| {
        let me = me.clone();
        Box::pin(async move { short(&e.regrant_content_to(&me).await.map(|r| r.granted.len())) })
    });
    let (who, device) = (p.pen.iss.clone(), d.pen.iss.clone());
    let of_one: Door = Box::new(move |e| {
        let (who, device) = (who.clone(), device.clone());
        Box::pin(async move { short(&e.rekey_self_occurrence_add(&who, &[device]).await) })
    });
    for (name, door) in [
        ("regrant_content", &all),
        ("regrant_content_to", &to_one),
        ("rekey_self_occurrence_add", &of_one),
    ] {
        for (how, files) in both().await {
            cut(
                &format!("{name}{how}"),
                &files,
                &node(0xC1, &[]),
                &[&known, &notes, &on_the_list],
                door,
                &[],
            )
            .await
            // the signed rows, as where a device is added
            .is(
                &[
                    "replace_at_rest_grant",
                    "replace_at_rest_grant",
                    "put_edition2_statement",
                    "put_edition2_statement",
                ],
                &[
                    ("+1 BLOB_GRANT", "+1-1 BLOB_GRANT, +1-2 key_grant:.axis"),
                    ("+2 BLOB_GRANT", "-2 key_grant:.axis"),
                    ("+2 BLOB_GRANT, +1 key_grant:.axis", "-1 key_grant:.axis"),
                ],
            );
        }
    }
}

/// The owner's half of a binding comes to the node it is about, which adds its own.
#[tokio::test]
async fn an_owner_binds_a_node() {
    use ciris_persist::ask::produce::BindingScope;
    let _one = ONE_AT_A_TIME.lock().await;
    let (owner, own) = (person(0xE1, M).await, person(0xE2, M).await);
    let e = &own.engine;
    let said = e.register_self_federation_key("node", None, None).await;
    said.expect("its record");
    puts(&[&owner.record])(e).await;
    let at = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
    let (scope, scopes) = (BindingScope::Federation, ["infra:attest".to_owned()]);
    let (iss, kid) = (&owner.pen.iss, hex::encode(owner.pen.kid));
    let draft = e.owner_binding_draft(&own.pen.iss, &scopes, iss, &kid, &scope, None, at);
    let half = owner
        .engine
        .sign_draft(&draft.await.expect("a draft"))
        .await;
    let half = half.expect("signed");
    let known = all_of(&held_by(e).await);
    let bind: Door = Box::new(move |e| {
        let half = half.clone();
        Box::pin(async move {
            let said = e.submit_owner_binding(&half).await.expect("submitted");
            assert!(said.is_seated(), "{said:?}");
            "seated".into()
        })
    });
    for (how, files) in both().await {
        cut(
            &format!("an owner binds a node{how}"),
            &files,
            &node(0xE2, &[]),
            &[&known],
            &bind,
            &[],
        )
        .await
        .is(&["put_edition2_statement", "put_edition2_statement"], &[]);
    }
}
