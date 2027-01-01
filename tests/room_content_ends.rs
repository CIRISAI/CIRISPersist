//! CC 3.1.3.2, "A room's content after a member's seat ends": the tips a
//! removal or a resignation names (`Engine::room_tips_of`). On sqlite, and on
//! postgres when `CIRIS_PERSIST_TEST_PG_URL` is set.
#![cfg(any(feature = "sqlite", feature = "postgres"))]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    content_edit, content_row, content_withdraw, file_row, found_room, further_voice, ContentFacts,
    FileAddress, FileBody, Founder, Founding, GroupKind, Pen, Retraction, RoomVoice,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

async fn person(dsn: &str) -> Person {
    let seed = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "room-tips").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("room-tips-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("room-tips".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
    }
}

async fn sign(p: &Person, d: &Draft) -> Vec<u8> {
    p.engine.sign_draft(d).await.expect("sign draft")
}

async fn put(e: &Engine, st: &[u8]) -> RowId {
    e.put_edition2_statement(st, None).await.expect("kept");
    RowId::of_statement(st).expect("row id")
}

/// A room founded by `ps`, all signing, held by `at`.
async fn room(at: &Engine, ps: &[&Person]) -> (String, RowId) {
    let founders: Vec<Founder> = ps
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        })
        .collect();
    let holder = [ps[0].pen.iss.as_str()];
    let duties: [(&str, &[&str]); 1] = [("moderate", &holder)];
    let founded = found_room(
        &ps[0].pen,
        &Founding {
            kind: GroupKind::Community,
            name: "a room",
            founders: &founders,
            duty_holders: &duties,
            consensus_protocol: "majority",
            founded_at_ms: 1_000,
            nonce: &fresh(),
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found");
    let first = sign(ps[0], &founded.draft).await;
    let head = put(at, &first).await;
    for p in &ps[1..] {
        put(at, &sign(p, &further_voice(&first, &p.pen).unwrap()).await).await;
    }
    (founded.group, head)
}

fn facts<'a>(
    group: &'a str,
    head: &'a RowId,
    prev: Option<&'a RowId>,
    further_prev: &'a [[u8; 32]],
    at: u64,
) -> ContentFacts<'a> {
    ContentFacts {
        kind: GroupKind::Community,
        group,
        head: &head.0,
        prev: prev.map(|p| &p.0),
        further_prev,
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: at,
    }
}

fn words(n: u64) -> Value {
    Value::Map(vec![(Value::Text("a".into()), Value::Uint(n))])
}

async fn post(by: &Person, f: &ContentFacts<'_>) -> Vec<u8> {
    let d = content_row(&by.pen, "chat:message:v1", &words(f.asserted_at_ms), f).expect("a post");
    sign(by, &d.draft).await
}

/// A file that carries its bytes in its row.
async fn small_file(by: &Person, f: &ContentFacts<'_>) -> Vec<u8> {
    let bytes = format!("a small file of {}", f.asserted_at_ms).into_bytes();
    let digest = format!("sha256:{}", {
        use sha2::Digest as _;
        hex::encode(sha2::Sha256::digest(&bytes))
    });
    let body = FileBody::Public {
        format: "text/plain",
        name: "f",
        codec: None,
    };
    let at = FileAddress::Digest(&digest);
    let d = file_row(&by.pen, at, bytes.len() as u64, Some(&bytes), &body, f).expect("a file");
    sign(by, &d.draft).await
}

async fn run(dsn: &str) {
    let (a, b) = (person(dsn).await, person(dsn).await);
    let e = &a.engine;
    for p in [&a, &b] {
        put(e, &p.record).await;
    }
    let (here, h) = room(e, &[&a, &b]).await;
    let (there, t) = room(e, &[&a, &b]).await;
    let who = &b.pen.iss;
    let tips = |room: String| async move { e.room_tips_of(&room, who).await.expect("tips").tips };
    assert!(tips(here.clone()).await.is_empty(), "nothing said, no tip");

    // A chain of two, and two messages from two devices that did not know of
    // each other: three branches would be two after the second is named.
    let m1_st = post(&b, &facts(&here, &h, None, &[], 2_000)).await;
    let m1 = put(e, &m1_st).await;
    let m2 = put(e, &post(&b, &facts(&here, &h, Some(&m1), &[], 2_100)).await).await;
    let m3 = put(e, &post(&b, &facts(&here, &h, Some(&m1), &[], 2_200)).await).await;
    assert_eq!(
        tips(here.clone()).await,
        [m3, m2],
        "a fork is two tips, the newest first"
    );
    // The next message joins them, an old loose one among them.
    let loose = put(e, &post(&b, &facts(&here, &h, None, &[], 1_500)).await).await;
    let m4 = put(
        e,
        &post(&b, &facts(&here, &h, Some(&m3), &[m2.0, loose.0], 2_300)).await,
    )
    .await;
    assert_eq!(tips(here.clone()).await, [m4]);

    // Another room's row, another author's, and a retraction are no tips.
    let elsewhere = put(e, &post(&b, &facts(&there, &t, None, &[], 2_400)).await).await;
    put(e, &post(&a, &facts(&here, &h, None, &[], 2_500)).await).await;
    // An answer of A's that names B's row as its own predecessor hides nothing.
    put(e, &post(&a, &facts(&here, &h, Some(&m4), &[], 2_600)).await).await;
    let gone = content_withdraw(
        &b.pen,
        &Retraction {
            target_statement: &m1_st,
            head: &h.0,
            voice: RoomVoice::Public,
            asserted_at_ms: 2_700,
        },
    )
    .expect("a retraction");
    put(e, &sign(&b, &gone).await).await;
    assert_eq!(tips(here.clone()).await, [m4]);
    assert_eq!(tips(there.clone()).await, [elsewhere]);

    // An edit and a file are content rows like any other.
    let edit = content_edit(
        &b.pen,
        "chat:message:v1",
        &m1_st,
        &words(7),
        &facts(&here, &h, None, &[], 2_800),
    )
    .expect("an edit");
    let edit = put(e, &sign(&b, &edit.draft).await).await;
    let file = put(
        e,
        &small_file(&b, &facts(&here, &h, None, &[], 2_900)).await,
    )
    .await;
    assert_eq!(tips(here.clone()).await, [file, edit, m4]);

    // A file goes whole when it is withdrawn, so as the newest it holds good itself alone (CC
    // 3.1.3.2): what stands behind it is named too, over several files. In the middle of the
    // messages it is passed.
    let behind = [edit.0, m4.0];
    let f2 = small_file(&b, &facts(&here, &h, Some(&file), &behind, 2_910)).await;
    let f2 = put(e, &f2).await;
    let f3 = small_file(&b, &facts(&here, &h, Some(&f2), &[], 2_920)).await;
    let f3 = put(e, &f3).await;
    let all = [f3, f2, file, edit, m4];
    assert_eq!(tips(here.clone()).await, all);
    let good = e.trusted_through_of(who).await.expect("the key's");
    assert!(all.iter().all(|id| good.contains(id)), "{good:?}");
    let m5 = put(e, &post(&b, &facts(&here, &h, Some(&f3), &[], 2_930)).await).await;
    assert_eq!(tips(here.clone()).await, [m5]);
    let good = e.trusted_through_of(who).await.expect("the key's");
    assert!(good.contains(&m5) && !all.iter().any(|id| good.contains(id)));

    // More than one row can name: the newest go first, the rest take rows of
    // their own.
    for i in 0..70u64 {
        put(e, &post(&b, &facts(&there, &t, None, &[], 3_000 + i)).await).await;
    }
    let many = e.room_tips_of(&there, &b.pen.iss).await.expect("tips");
    assert_eq!(many.tips.len(), 71);
    assert_eq!(many.tips.last(), Some(&elsewhere), "the oldest is last");
    let lists = many.in_rows();
    assert_eq!(lists.iter().map(Vec::len).collect::<Vec<_>>(), [64, 7]);
    assert_eq!(many.to_name(), lists[0]);
    assert!(lists[0].is_sorted() && !lists[0].contains(&elsewhere));
    assert!(e.room_tips_of("not-a-room", &b.pen.iss).await.is_err());
}

/// A room of three; C leaves, then B, who names no tip. A alone writes the rows
/// that keep B's messages, 64 to a row.
async fn run_keeps(dsn: &str) {
    use ciris_persist::ask::produce::{membership_keeps, resign, Keeps, ResignRefs, VoiceEntries};
    use ciris_persist::ask::seats::{group_id32, keeps_cites};
    let (a, b, c) = (person(dsn).await, person(dsn).await, person(dsn).await);
    let e = &a.engine;
    for p in [&a, &b, &c] {
        put(e, &p.record).await;
    }
    let (chat, h) = room(e, &[&a, &b, &c]).await;
    for i in 0..70u64 {
        put(e, &post(&b, &facts(&chat, &h, None, &[], 2_000 + i)).await).await;
    }
    let leaves = |p: &Person, at: u64| {
        resign(
            &p.pen,
            GroupKind::Community,
            &chat,
            &ResignRefs::PublicRoom {
                head: &h.0,
                voice: None,
                cites: &[],
                trusted_through: &[],
            },
            None,
            at,
        )
        .expect("a resignation")
    };
    let c_left = put(e, &sign(&c, &leaves(&c, 2_900)).await).await;
    let end = put(e, &sign(&b, &leaves(&b, 3_000)).await).await;
    let gid = group_id32(&chat).expect("group id");
    let others = keeps_cites(e.federation_directory().as_ref(), &gid, &[h], &b.pen.iss)
        .await
        .expect("cites");
    assert_eq!(others.cites, [c_left], "another member's end, not B's own");
    let others: Vec<[u8; 32]> = others.cites.iter().map(|r| r.0).collect();
    let tips = e.room_tips_of(&chat, &b.pen.iss).await.expect("tips");
    assert_eq!(tips.tips.len(), 70, "a resignation is no content row");
    // After leaving B writes on at the old head, naming an earlier message and
    // dated before the end. What was held before the end is as it was.
    let oldest = *tips.tips.last().expect("a tip");
    let late = put(
        e,
        &post(&b, &facts(&chat, &h, Some(&oldest), &[], 2_950)).await,
    )
    .await;
    let now = e.room_tips_of(&chat, &b.pen.iss).await.expect("tips").tips;
    assert!(now.contains(&late) && !now.contains(&oldest));
    let before = e.room_tips_before(&chat, &b.pen.iss, &end).await;
    assert_eq!(before.expect("tips"), Some(tips.clone()));
    // A device added later holds the end first: it cannot tell. Of a member who
    // wrote nothing it can.
    if dsn.starts_with("sqlite") {
        let d = person(dsn).await;
        let dir = e.federation_directory();
        for p in [&a, &b, &c] {
            put(&d.engine, &p.record).await;
        }
        for id in [h, c_left, end, late, oldest] {
            for st in dir.edition2_voices(&id).await.expect("statements") {
                put(&d.engine, &st).await;
            }
        }
        let told = |who: String, end: RowId| {
            let (d, chat) = (&d.engine, &chat);
            async move {
                d.room_tips_before(chat, &who, &end)
                    .await
                    .expect("an answer")
            }
        };
        assert_eq!(told(b.pen.iss.clone(), end).await, None);
        assert_eq!(
            told(c.pen.iss.clone(), c_left).await,
            Some(Default::default())
        );
    }
    let unheld = RowId(fresh());
    assert!(e
        .room_tips_before(&chat, &b.pen.iss, &unheld)
        .await
        .is_err());
    let keeps = |pen: &Pen, list: &[RowId], entries: VoiceEntries<'_>| {
        let ids: Vec<[u8; 32]> = list.iter().map(|r| r.0).collect();
        membership_keeps(
            pen,
            &Keeps {
                kind: GroupKind::Community,
                group: &chat,
                member: &b.pen.iss,
                head: &h.0,
                end: &end.0,
                voice_entries: entries,
                tips: &ids,
                voice: RoomVoice::Public,
                asserted_at_ms: 4_000,
            },
        )
        .map_err(|err| err.to_string())
    };
    let lists = tips.in_rows();
    assert_eq!(lists.len(), 2);
    let dir = e.federation_directory();
    for list in &lists {
        let id = put(
            e,
            &sign(
                &a,
                &keeps(&a.pen, list, VoiceEntries::NoneCited).expect("a draft"),
            )
            .await,
        )
        .await;
        let Ok(ciris_persist::ask::rows::Loaded::Row(r)) =
            ciris_persist::ask::rows::load_row(dir.as_ref(), &id).await
        else {
            panic!("the row reads");
        };
        let named = |role: &str| -> Vec<RowId> {
            let mut v: Vec<RowId> = r
                .refs
                .iter()
                .filter(|n| n.role == role)
                .map(|n| n.row)
                .collect();
            v.sort_unstable();
            v
        };
        assert_eq!(&named("trusted_through"), list);
        assert_eq!(named("also:cites"), [end]);
        assert_eq!(r.author, None, "a counted row");
    }
    // Beside the end it cites C's, who is no longer counted either (CC 3.1.3.2;
    // CIRISVerify takes more than one citation from 27.4.0 on).
    let both = keeps(&a.pen, &lists[1], VoiceEntries::Cite(&others)).expect("a draft");
    let both = sign(&a, &both).await;
    let mut ends = vec![end, c_left];
    ends.sort_unstable();
    let mut cited: Vec<RowId> = ciris_persist::ask::rows::decode_statement(&both)
        .expect("a statement")
        .names
        .iter()
        .filter(|n| n.role == "also:cites")
        .map(|n| n.row)
        .collect();
    cited.sort_unstable();
    assert_eq!(cited, ends);
    let both = put(e, &both).await;
    let Ok(ciris_persist::ask::rows::Loaded::Row(r)) =
        ciris_persist::ask::rows::load_row(dir.as_ref(), &both).await
    else {
        panic!("the row that cites both ends reads");
    };
    assert_eq!(r.author, None, "a counted row");
    assert!(
        keeps(&a.pen, &[], VoiceEntries::NoneCited).is_err(),
        "no tip"
    );
    assert!(
        keeps(&a.pen, &tips.tips, VoiceEntries::NoneCited).is_err(),
        "more than 64"
    );
    assert!(
        keeps(&a.pen, &[lists[0][0]; 2], VoiceEntries::NoneCited).is_err(),
        "one twice"
    );
    assert!(
        keeps(&b.pen, &lists[1], VoiceEntries::NoneCited).is_err(),
        "the member who left"
    );
}

/// The rows of `room` out of its content, each with why and whether it came
/// after the end.
async fn out(e: &Engine, room: &str) -> Vec<(RowId, &'static str, Option<bool>)> {
    let all = e.rooms_content_out().await.expect("the reading");
    // What is kept is what a reading now would say.
    let now =
        ciris_persist::ask::seats::room_content::room_out(e.federation_directory().as_ref(), room)
            .await
            .expect("the reading");
    assert_eq!(all.get(room).cloned().unwrap_or_default(), now);
    let mut v: Vec<_> = all
        .get(room)
        .map(|r| {
            assert!(r.undecided.is_empty(), "{r:?}");
            r.out
                .iter()
                .map(|o| (o.row, o.why.as_str(), o.came_after_end))
                .collect()
        })
        .unwrap_or_default();
    v.sort_unstable();
    v
}

fn sorted<T: Ord>(mut v: Vec<T>) -> Vec<T> {
    v.sort_unstable();
    v
}

/// CIRISPersist#1381: a member who was removed goes on writing at the old head.
/// What the removal holds good stays in the content, with the rows behind it;
/// nothing they write afterwards comes in, and nobody else's row is touched.
async fn run_removed(dsn: &str) {
    use ciris_persist::ask::produce::{counted_removal, Change, VoiceEntries};
    let (a, b, c) = (person(dsn).await, person(dsn).await, person(dsn).await);
    let e = &a.engine;
    for p in [&a, &b, &c] {
        put(e, &p.record).await;
    }
    let (here, h) = room(e, &[&a, &b, &c]).await;
    let (quiet, q) = room(e, &[&a, &b, &c]).await;
    let m1 = put(e, &post(&b, &facts(&here, &h, None, &[], 2_000)).await).await;
    let m2 = put(e, &post(&b, &facts(&here, &h, Some(&m1), &[], 2_100)).await).await;
    let loose = put(e, &post(&b, &facts(&here, &h, None, &[], 2_200)).await).await;
    put(e, &post(&c, &facts(&here, &h, None, &[], 2_300)).await).await;
    put(e, &post(&b, &facts(&quiet, &q, None, &[], 2_400)).await).await;
    assert!(
        e.rooms_content_out().await.expect("the reading").is_empty(),
        "nobody left: nothing to read"
    );

    // A and C remove B and hold good what B's newest chained message reaches.
    let removal = counted_removal(
        &a.pen,
        &Change {
            kind: GroupKind::Community,
            group: &here,
            member: &b.pen.iss,
            head: &h.0,
            further_heads: &[],
            effective_at_ms: 3_000,
            asserted_at_ms: 3_000,
            voice: RoomVoice::Public,
            voice_entries: VoiceEntries::NoneCited,
        },
        3_000,
        &[m2.0],
        None,
    )
    .expect("a removal");
    let removal = sign(&a, &removal).await;
    let after = put(e, &removal).await;
    let one_voice = out(e, &here).await;
    assert!(
        one_voice.is_empty(),
        "one voice removes nobody: {one_voice:?}"
    );
    put(
        e,
        &sign(&c, &further_voice(&removal, &c.pen).unwrap()).await,
    )
    .await;
    assert_eq!(
        out(e, &here).await,
        [(loose, "not_held_good", Some(false))],
        "a tip and what is behind it stay"
    );

    // B writes on: at the old head, dated before the removal and long after it,
    // behind a kept message, and at the head that leaves B out.
    let early = put(e, &post(&b, &facts(&here, &h, None, &[], 2_900)).await).await;
    let late = put(e, &post(&b, &facts(&here, &h, Some(&m2), &[], 9_000)).await).await;
    assert_eq!(out(e, &here).await.len(), 3, "read between two of B's rows");
    let over = put(e, &post(&b, &facts(&here, &after, None, &[], 9_100)).await).await;
    assert_eq!(out(e, &here).await.len(), 4);
    // The others go on too, at either head.
    put(e, &post(&c, &facts(&here, &after, None, &[], 9_200)).await).await;
    put(e, &post(&a, &facts(&here, &h, None, &[], 9_300)).await).await;
    let want = sorted(vec![
        (loose, "not_held_good", Some(false)),
        (early, "not_held_good", Some(true)),
        (late, "not_held_good", Some(true)),
        (over, "no_seat", Some(true)),
    ]);
    assert_eq!(out(e, &here).await, want);
    assert!(out(e, &quiet).await.is_empty(), "another room is untouched");
}

/// Who leaves naming no tip leaves nothing in the content; with the tips named,
/// all of it stays.
async fn run_left(dsn: &str) {
    use ciris_persist::ask::produce::{resign, ResignRefs};
    for named in [false, true] {
        let (a, b) = (person(dsn).await, person(dsn).await);
        let e = &a.engine;
        for p in [&a, &b] {
            put(e, &p.record).await;
        }
        let (chat, h) = room(e, &[&a, &b]).await;
        let m1 = put(e, &post(&b, &facts(&chat, &h, None, &[], 2_000)).await).await;
        let m2 = put(e, &post(&b, &facts(&chat, &h, Some(&m1), &[], 2_100)).await).await;
        let m3 = put(e, &post(&b, &facts(&chat, &h, None, &[], 2_200)).await).await;
        put(e, &post(&a, &facts(&chat, &h, None, &[], 2_300)).await).await;
        let tips: Vec<[u8; 32]> = if named {
            let t = e.room_tips_of(&chat, &b.pen.iss).await.expect("tips");
            t.to_name().iter().map(|r| r.0).collect()
        } else {
            Vec::new()
        };
        let left = resign(
            &b.pen,
            GroupKind::Community,
            &chat,
            &ResignRefs::PublicRoom {
                head: &h.0,
                voice: None,
                cites: &[],
                trusted_through: &tips,
            },
            None,
            3_000,
        )
        .expect("a resignation");
        put(e, &sign(&b, &left).await).await;
        let want = if named {
            Vec::new()
        } else {
            sorted(
                [m1, m2, m3]
                    .map(|m| (m, "not_held_good", Some(false)))
                    .to_vec(),
            )
        };
        assert_eq!(out(e, &chat).await, want, "tips named: {named}");
        let late = put(e, &post(&b, &facts(&chat, &h, None, &[], 2_900)).await).await;
        assert!(out(e, &chat)
            .await
            .contains(&(late, "not_held_good", Some(true))));
    }
}

/// The same key leaves and is admitted again. Each stay is read by its own end:
/// a row that names the old head belongs to the old stay, whenever it is signed.
async fn run_came_back(dsn: &str) {
    use ciris_persist::ask::produce::{
        accept_invitation, counted_widening, propose_member, resign, Change, Proposal, ResignRefs,
        VoiceEntries,
    };
    let (a, b) = (person(dsn).await, person(dsn).await);
    let e = &a.engine;
    for p in [&a, &b] {
        put(e, &p.record).await;
    }
    let (chat, h) = room(e, &[&a, &b]).await;
    let m1 = put(e, &post(&b, &facts(&chat, &h, None, &[], 2_000)).await).await;
    let loose = put(e, &post(&b, &facts(&chat, &h, None, &[], 2_100)).await).await;
    let left = resign(
        &b.pen,
        GroupKind::Community,
        &chat,
        &ResignRefs::PublicRoom {
            head: &h.0,
            voice: None,
            cites: &[],
            trusted_through: &[m1.0],
        },
        None,
        3_000,
    )
    .expect("a resignation");
    let left = put(e, &sign(&b, &left).await).await;
    let cites = [left.0];
    let entries = VoiceEntries::Cite(&cites);
    let invite = propose_member(
        &a.pen,
        &b.pen.iss,
        &Proposal {
            voice_entries: entries,
            kind: GroupKind::Community,
            group: &chat,
            head: &h.0,
            role: None,
            asserted_at_ms: 4_000,
            expires_at_ms: 9_000_000,
            voice: RoomVoice::Public,
        },
    )
    .expect("an invitation");
    let invite = put(e, &sign(&a, &invite).await).await;
    let yes = accept_invitation(
        &b.pen,
        GroupKind::Community,
        &chat,
        &invite.0,
        None,
        &RoomVoice::Public,
        &[],
        4_010,
    )
    .expect("an acceptance");
    let yes = put(e, &sign(&b, &yes).await).await;
    let back = counted_widening(
        &a.pen,
        &Change {
            voice_entries: entries,
            kind: GroupKind::Community,
            group: &chat,
            member: &b.pen.iss,
            head: &h.0,
            further_heads: &[],
            effective_at_ms: 4_020,
            asserted_at_ms: 4_020,
            voice: RoomVoice::Public,
        },
        &yes.0,
        None,
        4_020,
    )
    .expect("a widening");
    let back = put(e, &sign(&a, &back).await).await;
    let gid = ciris_persist::ask::seats::group_id32(&chat).expect("group id");
    let now = ciris_persist::ask::seats::concluded_room(e.federation_directory().as_ref(), &gid)
        .await
        .expect("the room");
    assert!(now.roster().contains(&b.pen.iss), "B is back");
    put(e, &post(&b, &facts(&chat, &back, None, &[], 5_000)).await).await;
    let old = put(e, &post(&b, &facts(&chat, &h, None, &[], 5_100)).await).await;
    let want = sorted(vec![
        (loose, "not_held_good", Some(false)),
        (old, "not_held_good", Some(true)),
    ]);
    assert_eq!(out(e, &chat).await, want);
}

/// Nothing waits for a message somebody never got (CIRISServer#1134): not a
/// report of the message after it, and not a removal that holds it good.
async fn run_not_held() {
    use ciris_persist::ask::moderation::{content_class_flag, content_class_flags, Flag, RoomAct};
    use ciris_persist::ask::produce::{counted_removal, Change, VoiceEntries};
    const DSN: &str = "sqlite::memory:";
    let (a, b, c) = (person(DSN).await, person(DSN).await, person(DSN).await);
    let e = &a.engine;
    let records = [&a.record, &b.record, &c.record];
    for r in records {
        put(e, r).await;
    }
    let (here, h) = room(e, &[&a, &b, &c]).await;
    let founding = e
        .federation_directory()
        .edition2_voices(&h)
        .await
        .expect("the founding record");
    let m1 = post(&b, &facts(&here, &h, None, &[], 2_000)).await;
    let m1_id = RowId::of_statement(&m1).expect("row id");
    let m2 = post(&b, &facts(&here, &h, Some(&m1_id), &[], 2_100)).await;
    let m2_id = RowId::of_statement(&m2).expect("row id");
    let flag = |by: &Person, at: u64| {
        content_class_flag(
            &by.pen,
            &RoomAct {
                kind: GroupKind::Community,
                group: &here,
                head: &h.0,
                voice: RoomVoice::Public,
                asserted_at_ms: at,
            },
            &Flag {
                after: &[],
                item: &m2_id.0,
                author: &b.pen.iss,
                class: "reported",
            },
        )
        .expect("a report")
    };
    let by_member = sign(&c, &flag(&c, 2_200)).await;
    let by_moderator = sign(&a, &flag(&a, 2_300)).await;
    let removal = counted_removal(
        &a.pen,
        &Change {
            kind: GroupKind::Community,
            group: &here,
            member: &b.pen.iss,
            head: &h.0,
            further_heads: &[],
            effective_at_ms: 3_000,
            asserted_at_ms: 3_000,
            voice: RoomVoice::Public,
            voice_entries: VoiceEntries::NoneCited,
        },
        3_000,
        &[m2_id.0],
        None,
    )
    .expect("a removal");
    let removal = sign(&a, &removal).await;
    let second = sign(&c, &further_voice(&removal, &c.pen).unwrap()).await;

    // This node never got the first message, and gets the second one last.
    let node = person(DSN).await.engine;
    for r in records.into_iter().chain(&founding) {
        put(&node, r).await;
    }
    put(&node, &m2).await;
    put(&node, &by_member).await;
    put(&node, &by_moderator).await;
    let gid = ciris_persist::ask::seats::group_id32(&here).expect("group id");
    let dir = node.federation_directory();
    let read = content_class_flags(dir.as_ref(), &gid, &m2_id)
        .await
        .expect("the reports");
    assert_eq!(read.flags.len(), 2, "both reports are read: {read:?}");
    assert!(read.waiting.is_empty(), "{read:?}");

    let node = person(DSN).await.engine;
    for r in records
        .into_iter()
        .chain(&founding)
        .chain([&removal, &second])
    {
        put(&node, r).await;
    }
    let dir = node.federation_directory();
    let now = ciris_persist::ask::seats::concluded_room(dir.as_ref(), &gid)
        .await
        .expect("the room");
    assert!(
        !now.roster().contains(&b.pen.iss),
        "a removal does not wait for a message it holds good"
    );
    put(&node, &m2).await;
    assert!(
        out(&node, &here).await.is_empty(),
        "and holds it good when it comes"
    );
    put(&node, &m1).await;
    assert!(out(&node, &here).await.is_empty(), "with what is behind it");
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_nothing_waits_for_a_message_not_held() {
    Box::pin(run_not_held()).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_the_newest_rows_of_a_member_in_a_room() {
    Box::pin(run("sqlite::memory:")).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_removed_members_later_rows_are_not_in_the_content() {
    Box::pin(run_removed("sqlite::memory:")).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_leaver_keeps_in_the_content_what_the_resignation_names() {
    Box::pin(run_left("sqlite::memory:")).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_each_stay_is_read_by_its_own_end() {
    Box::pin(run_came_back("sqlite::memory:")).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_who_stayed_keeps_the_others_messages() {
    Box::pin(run_keeps("sqlite::memory:")).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_the_newest_rows_of_a_member_in_a_room() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    Box::pin(run(&dsn)).await;
    Box::pin(run_keeps(&dsn)).await;
    Box::pin(run_left(&dsn)).await;
    Box::pin(run_came_back(&dsn)).await;
    fresh_pg::drop_pg(&base, &name).await;
}

/// On a store of its own: the reading is over every room held.
#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_removed_members_later_rows_are_not_in_the_content() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    Box::pin(run_removed(&dsn)).await;
    fresh_pg::drop_pg(&base, &name).await;
}
