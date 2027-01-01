//! v62.0.3 (CC 2.6.1.10) — witnesses of the rule "blind members are minted
//! as disclosures and held on the bytes plane", on sqlite and on postgres
//! (`CIRIS_PERSIST_TEST_PG_URL`).
//!
//! One body runs on each backend: a public room's chat row with a blind
//! `body.note` is minted, Verify accepts it and opens its disclosure; the
//! node holds the statement without it; a member of the room is given the
//! disclosure and a stranger is not (the Kernel's placement, read through
//! `ask::audience::may_receive`), and a later presentation is kept from a
//! member and not from a stranger; a recant cuts nothing; the author's
//! withdrawal (admitted by the Kernel's `withdraws::admits`) tombstones it,
//! the fetch comes back empty, and the row, its statements and its id stay
//! and still verify; a re-offer or a later presentation does not bring the
//! bytes back; a clear note is refused at the door. A `self` row's
//! disclosure is sealed at rest and opens to its digest.

use std::sync::Arc;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::family::{
    select::Act, verify_row_in_family_with, FamilyVerdict, SelectContext, VendoredFamilyModel,
};
use ciris_verify_core::edition2::keys::KeyRecordDirectory;
use ed25519_dalek::SigningKey;

use crate::ask::disclosures::{present, Fetched, KeepOutcome};
use crate::ask::produce::{
    content_recant, content_row, content_withdraw, file_row, found_room, further_voice,
    ContentFacts, FileAddress, FileBody, Founder, Founding, GroupKind, Pen, Retraction, RoomVoice,
};
use crate::federation::edition2::emit::{key_record_draft, Draft};
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::produce::{composite_public_key, signer_identity};
use crate::federation::erasable::{self, split};
use crate::signing::LocalSigner;
use crate::Engine;

/// The backend of an engine by its address, whichever store that is.
macro_rules! on_backend {
    ($engine:expr, $b:ident => $do:expr) => {
        match $engine.backend() {
            crate::BackendDispatch::Sqlite($b) => $do,
            #[cfg(feature = "ceg")]
            crate::BackendDispatch::Ceg($b) => $do,
            #[cfg(feature = "postgres")]
            crate::BackendDispatch::Postgres($b) => $do,
        }
    };
}

struct Person {
    signer: Arc<LocalSigner>,
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

fn signer_of(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "blind-disclosures").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("blind-disclosures-{seed}"),
        Some(Arc::new(mldsa)),
        Some("blind-disclosures".into()),
    ))
}

async fn person(seed: u8) -> Person {
    let signer = signer_of(seed);
    let engine = Engine::with_signer_pre_genesis(signer.clone(), "sqlite::memory:")
        .await
        .expect("engine");
    engine
        .set_local_device_keys(Default::default())
        .await
        .expect("the sweep the keys start");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        signer,
        engine,
        pen: Pen { kid, iss },
        record,
    }
}

/// Store `key`'s own `key:record` on `d` (its `iss` and `sub` are `me`).
async fn hold_record_of<D>(d: &D, key: &ciris_crypto::composite::CompositeSigningKey, me: &str)
where
    D: crate::federation::FederationDirectory + ?Sized,
{
    let payload = crate::federation::edition2::emit::self_key_record_payload(
        key.public_key(),
        &["user"],
        0,
        None,
        None,
    )
    .expect("record payload");
    let st = ciris_verify_core::edition2::sign_row_statement(
        key,
        me,
        me,
        "scores",
        crate::federation::edition2::emit::KEY_RECORD_FAMILY,
        &payload,
        vec![],
    )
    .expect("record");
    d.put_edition2_statement(&crate::ask::rows::decode_statement(&st).expect("decode"))
        .await
        .expect("record held");
}

async fn sign(p: &Person, d: &Draft) -> Vec<u8> {
    p.engine.sign_draft(d).await.expect("sign draft")
}

/// Verify's verdict over `statement`: the row id and the members it opened.
fn verdict(statement: &[u8], kd: &KeyRecordDirectory) -> ([u8; 32], Vec<(Option<String>, Value)>) {
    let (_, payload) =
        crate::federation::edition2::liveness::statement_parts(statement).expect("parts");
    let ctx = SelectContext {
        act: Some(if payload.get_text("author").is_some() {
            Act::Own
        } else {
            Act::Group
        }),
        ..SelectContext::default()
    };
    match verify_row_in_family_with(statement, kd, &VendoredFamilyModel, &ctx) {
        FamilyVerdict::Valid { row, .. } => (
            row.row_id,
            row.disclosures
                .into_iter()
                .map(|d| (d.key, d.value))
                .collect(),
        ),
        other => panic!("Verify did not read Valid: {other:?}"),
    }
}

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// The one body, on `node` (an engine over the backend under test).
/// `own`: `node` is the author's own node, which keeps its copy (the
/// crate's `erasure::may_erase` `Keeps`) and serves it to no one; any other
/// holder tombstones the bytes.
async fn run(node: &Engine, a: &Person, b: &Person, x: &Person, own: bool) {
    let mut kd = KeyRecordDirectory::new();
    for p in [a, b, x] {
        kd.insert(p.record.clone()).expect("record filed");
        node.put_edition2_statement(&p.record, None)
            .await
            .expect("record");
    }
    let founders: Vec<Founder> = [a, b]
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        })
        .collect();
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "notes",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &[9; 32],
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fa = sign(a, &founded.draft).await;
    let fb = sign(b, &further_voice(&fa, &b.pen).expect("voice")).await;
    let (head, _) = verdict(&fa, &kd);
    node.put_edition2_statement(&fa, None)
        .await
        .expect("founding a");
    node.put_edition2_statement(&fb, None)
        .await
        .expect("founding b");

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
    let note = "a free-text note about the member";
    let body = Value::Map(vec![(t("note"), t(note))]);
    // The producer mints the members the family blinds (CC 2.6.1.10): the
    // note, whatever the caller does.
    let blind = content_row(&a.pen, "chat:message:v1", &body, &facts).expect("content row");
    assert_eq!(blind.disclosures.disclosures.len(), 1);
    let clear = clear_of(&blind, &[("note", t(note))]);

    // A clear note is refused at the door.
    let clear_st = sign(a, &clear).await;
    let refused = node
        .put_edition2_statement(&clear_st, None)
        .await
        .expect_err("a clear note is refused");
    assert!(
        format!("{refused:?} {refused}").contains("blind_member_sealed"),
        "refused as blind_member_sealed: {refused:?}"
    );

    // Minted blind: Verify accepts it and opens the note.
    let bare = sign(a, &blind.draft).await;
    let st = erasable::with_disclosures(&bare, &blind.disclosures.disclosures).expect("present");
    let (row_id, opened) = verdict(&st, &kd);
    assert_eq!(opened, vec![(Some("note".to_owned()), t(note))]);
    // Withheld, the same row verifies under the same id.
    assert_eq!(verdict(&bare, &kd).0, row_id);
    let row = RowId(row_id);
    node.put_edition2_statement(&st, None).await.expect("kept");

    // Held without the disclosure.
    let dir = node.federation_directory();
    let voices = dir.edition2_voices(&row).await.expect("voices");
    assert_eq!(voices.len(), 1);
    assert_eq!(voices[0], bare, "the held statement is the bare statement");
    let (_, none) = split(&voices[0]).expect("statement");
    assert!(none.is_empty(), "the held statement carries no sd_claims");
    let served = dir
        .edition2_statement(&crate::federation::edition2::receipts::statement_id_of(&st).unwrap())
        .await
        .expect("served")
        .expect("held");
    assert_eq!(
        served, bare,
        "what is served to peers carries no disclosure"
    );

    // A member of the room is given it; a stranger is not.
    let Fetched::Disclosed(got) = node
        .fetch_disclosures(&b.pen.iss, &row)
        .await
        .expect("fetch")
    else {
        panic!("a member is given the disclosures");
    };
    assert_eq!(got, blind.disclosures);
    assert_eq!(
        node.fetch_disclosures(&x.pen.iss, &row)
            .await
            .expect("fetch"),
        Fetched::No,
        "a stranger is not"
    );
    let presented = present(&voices[0], &got).expect("presented");
    assert_eq!(verdict(&presented, &kd), (row_id, opened.clone()));

    // A later presentation by a peer: kept (already held) from a member,
    // refused from a stranger.
    assert!(matches!(
        node.put_disclosures(&b.pen.iss, &row, &blind.disclosures)
            .await
            .expect("member presents"),
        KeepOutcome::Kept { ref held, .. } if held.len() == 1
    ));
    assert_eq!(
        node.put_disclosures(&x.pen.iss, &row, &blind.disclosures)
            .await
            .expect("stranger presents"),
        KeepOutcome::NotInAudience
    );

    // A recant cuts nothing.
    let retraction = |at| Retraction {
        target_statement: &bare,
        head: &head,
        voice: RoomVoice::Public,
        asserted_at_ms: at,
    };
    let rc = sign(
        a,
        &content_recant(&a.pen, &retraction(2500)).expect("recant"),
    )
    .await;
    node.put_edition2_statement(&rc, None)
        .await
        .expect("recant kept");
    assert_eq!(
        node.fetch_disclosures(&b.pen.iss, &row)
            .await
            .expect("fetch"),
        Fetched::Disclosed(blind.disclosures.clone()),
        "a recant does not cut the disclosures"
    );

    // The author's withdrawal cuts them: a bytes-plane tombstone per digest,
    // under a header naming the withdrawal. The row and its id stay and verify.
    let wd = sign(
        a,
        &content_withdraw(&a.pen, &retraction(3000)).expect("withdraw"),
    )
    .await;
    node.put_edition2_statement(&wd, None)
        .await
        .expect("withdrawal kept");
    let wd_row = crate::federation::edition2::names::RowId::of_statement(&wd).unwrap();
    assert_eq!(
        crate::ask::disclosures::admitted_withdrawal(dir.as_ref(), &row)
            .await
            .unwrap()
            .map(|(w, _)| w),
        Some(wd_row),
        "the Kernel admits the author's withdrawal"
    );
    let digest = blind.disclosures.digests()[0];
    let tombstone = dir
        .purge_tombstoned("blob", &hex::encode(digest))
        .await
        .unwrap();
    if own {
        assert!(tombstone.is_none(), "the author's own copy is kept");
    } else {
        let notice = tombstone.expect("a tombstone stands for the digest");

        let header = dir.purge_execution(&notice).await;
        if let Ok(Some(h)) = header {
            assert_eq!(
                h.legal_basis,
                crate::federation::steward_purge::WITHDRAWAL_DESCENT_BASIS
            );
            assert!(
                h.notice_jcs.contains(&wd_row.hex()),
                "the header names the withdrawal"
            );
        }
    }
    assert_eq!(
        node.fetch_disclosures(&b.pen.iss, &row)
            .await
            .expect("fetch"),
        Fetched::Disclosed(erasable::DisclosureSet::default()),
        "the fetch is gone"
    );
    let after = dir.edition2_voices(&row).await.expect("voices");
    assert_eq!(after, voices, "no signed byte changed");
    let (id_after, none_opened) = verdict(&after[0], &kd);
    assert_eq!(id_after, row_id, "the row id never changes");
    assert!(none_opened.is_empty());
    assert!(matches!(
        crate::ask::rows::load_row(dir.as_ref(), &row)
            .await
            .unwrap(),
        crate::ask::rows::Loaded::Row(_)
    ));

    // A later presentation is not kept: the withdrawal is held.
    assert_eq!(
        node.put_disclosures(&b.pen.iss, &row, &blind.disclosures)
            .await
            .expect("member presents"),
        KeepOutcome::Withdrawn
    );
    node.put_edition2_statement(&st, None)
        .await
        .expect("re-offer admitted");
    assert_eq!(
        node.fetch_disclosures(&b.pen.iss, &row)
            .await
            .expect("fetch"),
        Fetched::Disclosed(erasable::DisclosureSet::default()),
        "a re-offer does not bring the bytes back"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn i2610_sqlite_a_blind_note_is_held_fetched_by_audience_and_erased() {
    let (a, b, x) = (person(0x91).await, person(0x92).await, person(0x93).await);
    run(&a.engine, &a, &b, &x, true).await;
    let (a, b, x) = (person(0x94).await, person(0x95).await, person(0x96).await);
    run(&b.engine, &a, &b, &x, false).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn i2610_postgres_a_blind_note_is_held_fetched_by_audience_and_erased() {
    let Some(dsn) = crate::test_pg::isolated_dsn() else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let (a, b, x) = (person(0x91).await, person(0x92).await, person(0x93).await);
    let node = Engine::with_signer_pre_genesis(a.signer.clone(), &dsn)
        .await
        .expect("pg engine");
    node.set_local_device_keys(Default::default())
        .await
        .expect("the sweep the keys start");
    run(&node, &a, &b, &x, true).await;
    let Some(dsn) = crate::test_pg::isolated_dsn() else {
        return;
    };
    let (a, b, x) = (person(0x94).await, person(0x95).await, person(0x96).await);
    let node = Engine::with_signer_pre_genesis(b.signer.clone(), &dsn)
        .await
        .expect("pg engine");
    node.set_local_device_keys(Default::default())
        .await
        .expect("the sweep the keys start");
    run(&node, &a, &b, &x, false).await;
}

/// A chat message's words are minted blind (`content_row`'s `blind`): a
/// public room's text message and a private room's sealed one pass Verify
/// and are kept at the door without their disclosures. The public one's set
/// is fetched by a member and not by a stranger, and travels beside its
/// statement to a member on a rows-only link (`statement_for_peer`): the
/// member's node keeps it from the sending node and can read the words; a
/// stranger is sent the bare statement.
async fn chat_body(node: &Engine, a: &Person, b: &Person, x: &Person) {
    let mut kd = KeyRecordDirectory::new();
    for p in [a, b, x] {
        kd.insert(p.record.clone()).expect("record filed");
        for n in [node, &b.engine] {
            n.put_edition2_statement(&p.record, None)
                .await
                .expect("record");
        }
    }
    let founders: Vec<Founder> = [a, b]
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        })
        .collect();
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "words",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &[11; 32],
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fa = sign(a, &founded.draft).await;
    let fb = sign(b, &further_voice(&fa, &b.pen).expect("voice")).await;
    let (head, _) = verdict(&fa, &kd);
    for n in [node, &b.engine] {
        n.put_edition2_statement(&fa, None)
            .await
            .expect("founding a");
        n.put_edition2_statement(&fb, None)
            .await
            .expect("founding b");
    }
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

    // A public text message: `text` minted blind.
    let words = "hello, room";
    let body = Value::Map(vec![(t("text"), t(words))]);
    let bd = content_row(&a.pen, "chat:message:v1", &body, &facts).expect("row");
    assert_eq!(bd.disclosures.disclosures.len(), 1);
    let bare = sign(a, &bd.draft).await;
    let st = erasable::with_disclosures(&bare, &bd.disclosures.disclosures).unwrap();
    let (row_id, opened) = verdict(&st, &kd);
    assert_eq!(opened, vec![(Some("text".to_owned()), t(words))]);
    let row = RowId(row_id);
    node.put_edition2_statement(&st, None).await.expect("kept");
    let dir = node.federation_directory();
    assert_eq!(dir.edition2_voices(&row).await.unwrap(), vec![bare.clone()]);
    assert_eq!(
        node.fetch_disclosures(&b.pen.iss, &row).await.unwrap(),
        Fetched::Disclosed(bd.disclosures.clone()),
        "a member is given the words"
    );
    assert_eq!(
        node.fetch_disclosures(&x.pen.iss, &row).await.unwrap(),
        Fetched::No,
        "a stranger is not"
    );

    // A rows-only link: the set travels beside its statement to a member;
    // a stranger is sent the bare statement.
    let to_b = node
        .statement_for_peer(&b.pen.iss, &row)
        .await
        .unwrap()
        .expect("held");
    assert_eq!(
        verdict(&to_b, &kd).1,
        opened,
        "the member can read the words"
    );
    assert_eq!(
        node.statement_for_peer(&x.pen.iss, &row)
            .await
            .unwrap()
            .expect("held"),
        bare,
        "a stranger is sent the bare statement"
    );
    // A late reader: the member's node holds the statement bare first; its
    // feed lists the row (the member may read it and holds no disclosure),
    // and a stranger's does not.
    b.engine
        .put_edition2_statement(&bare, None)
        .await
        .expect("held bare");
    let mut wanted = Vec::new();
    let mut cursor = None;
    loop {
        let (ids, next) = b
            .engine
            .disclosures_wanted_since(&b.pen.iss, cursor.as_ref(), 2)
            .await
            .unwrap();
        wanted.extend(ids);
        if next == cursor {
            break;
        }
        cursor = next;
    }
    assert_eq!(wanted, vec![row], "the member's node wants the words");
    assert!(b
        .engine
        .disclosures_wanted_since(&x.pen.iss, None, 1000)
        .await
        .unwrap()
        .0
        .is_empty());
    // The member's node keeps the set from the sending node (a founder of
    // the room); it holds the statement bare and serves the words.
    b.engine
        .apply_replicated_statement_from(&to_b, &row_id, &a.pen.iss)
        .await
        .expect("replicated");
    assert_eq!(
        b.engine
            .federation_directory()
            .edition2_voices(&row)
            .await
            .unwrap(),
        vec![bare.clone()]
    );
    assert_eq!(
        b.engine.fetch_disclosures(&b.pen.iss, &row).await.unwrap(),
        Fetched::Disclosed(bd.disclosures.clone()),
        "the receiving node kept the presented set"
    );
    assert!(
        b.engine
            .disclosures_wanted_since(&b.pen.iss, None, 1000)
            .await
            .unwrap()
            .0
            .is_empty(),
        "a held set is no longer wanted"
    );
    // An erased set never arrives: once a tombstone stands for its digest,
    // the row leaves the feed although its bytes are gone.
    let notice_id = "cd".repeat(32);
    let cut = on_backend!(b.engine, on => crate::ask::disclosures::cut_disclosures_for(
        on.as_ref(),
        &row,
        &crate::ask::disclosures::CutAct::Notice {
            notice_id: &notice_id,
            legal_basis: "community_standards",
            claimant: &a.pen.iss,
        },
        "node",
        chrono::Utc::now(),
    )
    .await)
    .unwrap();
    assert!(
        matches!(cut, crate::ask::disclosures::Cut::Tombstoned { .. }),
        "{cut:?}"
    );
    assert!(
        b.engine
            .disclosures_wanted_since(&b.pen.iss, None, 1000)
            .await
            .unwrap()
            .0
            .is_empty(),
        "an erased set is not wanted"
    );

    // A private room's sealed message: `sealed` minted blind.
    let (p_head, voice) = ([0xE1; 32], [0xE2; 32]);
    let p_facts = ContentFacts {
        kind: GroupKind::Community,
        group: &founded.group,
        head: &p_head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Private(&voice),
        asserted_at_ms: 2100,
    };
    let p_body = Value::Map(vec![(t("sealed"), Value::Bytes(vec![9; 24]))]);
    let pd = content_row(&a.pen, "chat:message:v1", &p_body, &p_facts).expect("private row");
    let p_bare = sign(a, &pd.draft).await;
    let p_st = erasable::with_disclosures(&p_bare, &pd.disclosures.disclosures).unwrap();
    let (p_id, p_opened) = verdict(&p_st, &kd);
    assert_eq!(p_opened.len(), 1);
    assert_eq!(p_opened[0].0.as_deref(), Some("sealed"));
    node.put_edition2_statement(&p_st, None)
        .await
        .expect("kept at the door");
    assert_eq!(
        dir.edition2_voices(&RowId(p_id)).await.unwrap(),
        vec![p_bare],
        "held without its disclosure"
    );
    assert!(
        !matches!(
            node.fetch_disclosures(&x.pen.iss, &RowId(p_id))
                .await
                .unwrap(),
            Fetched::Disclosed(_)
        ),
        "a stranger is not given a private room's set"
    );

    // The blind members of CC 2.6.1.10's list, one row each: a public
    // reaction's `emoji`, a public file's `name`, a private file's `sealed`.
    // Identifiers (`digest`, `size`, `epoch`, `minter`) stay clear.
    let emoji = Value::Map(vec![(t("emoji"), t("\u{1f44d}"))]);
    let ed = content_row(&a.pen, "chat:reaction:v1", &emoji, &facts).expect("reaction row");
    blind_case(node, &kd, a, b, x, "public emoji", ed, "emoji", true, &[]).await;
    let small = b"a small file";
    let small_digest = format!(
        "sha256:{}",
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(small))
    );
    let fd = file_row(
        &a.pen,
        FileAddress::Digest(&small_digest),
        small.len() as u64,
        Some(small),
        &FileBody::Public {
            format: "text/plain",
            name: "notes.txt",
            codec: None,
        },
        &facts,
    )
    .expect("public file row");
    blind_case(
        node,
        &kd,
        a,
        b,
        x,
        "public file name",
        fd,
        "name",
        true,
        &["digest", "size", "bytes", "format"],
    )
    .await;
    let big_digest = format!("sha256:{}", "ab".repeat(32));
    let sd = file_row(
        &a.pen,
        FileAddress::Digest(&big_digest),
        20_000,
        None,
        &FileBody::Private {
            epoch: 3,
            minter: &a.pen.iss,
            sealed: &[1, 2, 3],
        },
        &p_facts,
    )
    .expect("private file row");
    blind_case(
        node,
        &kd,
        a,
        b,
        x,
        "private file sealed",
        sd,
        "sealed",
        false,
        &["digest", "size", "epoch", "minter"],
    )
    .await;
}

/// The draft `blind` was minted from, with its blind members written back in
/// clear: what a producer that did not mint them would have signed. The door
/// refuses it (CC 2.6.1.10).
fn clear_of(blind: &erasable::BlindDraft, members: &[(&str, Value)]) -> Draft {
    let Value::Map(mut top) = ciris_verify_core::cde::decode(&blind.draft.payload).unwrap() else {
        panic!("payload is a map");
    };
    let body = top
        .iter_mut()
        .find(|(k, _)| k.as_text() == Some("body"))
        .map(|(_, v)| v)
        .expect("a body");
    let Value::Map(b) = body else {
        panic!("body is a map")
    };
    b.retain(|(k, _)| *k != Value::Simple(erasable::SIMPLE_REDACTED_KEYS));
    for (k, v) in members {
        b.push((t(k), v.clone()));
    }
    let payload = ciris_verify_core::cde::encode(&Value::Map(top));
    let sig_structure =
        ciris_verify_core::edition2::sig_structure(&blind.draft.protected, &payload);
    Draft {
        protected: blind.draft.protected.clone(),
        payload,
        sig_structure,
    }
}

/// The body members of a draft's payload that are in clear.
fn clear_body_members(draft: &Draft) -> Vec<String> {
    let Ok(Value::Map(top)) = ciris_verify_core::cde::decode(&draft.payload) else {
        return Vec::new();
    };
    top.iter()
        .find(|(k, _)| k.as_text() == Some("body"))
        .and_then(|(_, v)| match v {
            Value::Map(m) => Some(
                m.iter()
                    .filter_map(|(k, _)| k.as_text().map(str::to_owned))
                    .collect(),
            ),
            _ => None,
        })
        .unwrap_or_default()
}

/// One row of the blind list: `member` minted blind and the `clear` members
/// not; Verify accepts it and opens `member`; the node keeps it at the door
/// without its disclosure. A public row's set is given to a member of the
/// room and not to a stranger; no private row's set is given to a stranger.
#[allow(clippy::too_many_arguments)]
async fn blind_case(
    node: &Engine,
    kd: &KeyRecordDirectory,
    a: &Person,
    b: &Person,
    x: &Person,
    label: &str,
    bd: erasable::BlindDraft,
    member: &str,
    public: bool,
    clear: &[&str],
) {
    assert_eq!(bd.disclosures.disclosures.len(), 1, "{label}");
    let in_clear = clear_body_members(&bd.draft);
    assert!(
        !in_clear.iter().any(|k| k == member),
        "{label}: {in_clear:?}"
    );
    for c in clear {
        assert!(in_clear.iter().any(|k| k == c), "{label}: {c} in clear");
    }
    let bare = sign(a, &bd.draft).await;
    let st = erasable::with_disclosures(&bare, &bd.disclosures.disclosures).unwrap();
    let (id, opened) = verdict(&st, kd);
    assert_eq!(opened.len(), 1, "{label}");
    assert_eq!(opened[0].0.as_deref(), Some(member), "{label}");
    node.put_edition2_statement(&st, None)
        .await
        .unwrap_or_else(|e| panic!("{label}: kept at the door: {e}"));
    let row = RowId(id);
    assert_eq!(
        node.federation_directory()
            .edition2_voices(&row)
            .await
            .unwrap(),
        vec![bare],
        "{label}: held without its disclosure"
    );
    if public {
        assert_eq!(
            node.fetch_disclosures(&b.pen.iss, &row).await.unwrap(),
            Fetched::Disclosed(bd.disclosures.clone()),
            "{label}: a member is given the set"
        );
    }
    assert!(
        !matches!(
            node.fetch_disclosures(&x.pen.iss, &row).await.unwrap(),
            Fetched::Disclosed(_)
        ),
        "{label}: a stranger is not"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn i2610_sqlite_a_chat_messages_words_are_minted_blind_and_travel_to_members() {
    let (a, b, x) = (person(0x81).await, person(0x82).await, person(0x83).await);
    chat_body(&a.engine, &a, &b, &x).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn i2610_postgres_a_chat_messages_words_are_minted_blind_and_travel_to_members() {
    let Some(dsn) = crate::test_pg::isolated_dsn() else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let (a, b, x) = (person(0x81).await, person(0x82).await, person(0x83).await);
    let node = Engine::with_signer_pre_genesis(a.signer.clone(), &dsn)
        .await
        .expect("pg engine");
    node.set_local_device_keys(Default::default())
        .await
        .expect("the sweep the keys start");
    chat_body(&node, &a, &b, &x).await;
}

/// The producers that take a note mint it blind: a revocation's note and a
/// removal's free-text reason ride as a disclosure Verify opens; a code
/// stays in clear and mints nothing.
#[test]
fn i2610_producers_mint_a_note_blind() {
    use crate::federation::edition2::group::{membership_payload, MembershipRecord};
    use crate::federation::types::CommunityMembershipRevocation;
    let at = chrono::DateTime::from_timestamp_millis(5_000).unwrap();
    let open = |p: &Value, set: &erasable::DisclosureSet| {
        let claims: Vec<Value> = set
            .disclosures
            .iter()
            .map(|d| Value::Bytes(d.clone()))
            .collect();
        ciris_verify_core::edition2::disclosure::open(p, &claims).expect("opens")
    };
    let (p, set) = crate::federation::edition2::typed::revocation_payload(
        "urn:ietf:params:oauth:ckt:sha-256:a",
        "key",
        "compromise",
        at,
        at,
        None,
        Some("why it was revoked"),
        None,
        5_000,
        &crate::ask::produce::BindingScope::Federation,
    )
    .expect("revocation");
    assert!(p
        .get_text("body")
        .is_some_and(|b| b.get_text("note").is_none()));
    let o = open(&p, &set);
    assert_eq!(o.len(), 1);
    assert_eq!(o[0].value, t("why it was revoked"));

    let removal = |reason: &str| {
        MembershipRecord::CommunityRemoval(CommunityMembershipRevocation {
            community_key_id: "c".into(),
            removed_identity_key_id: "m".into(),
            removed_at: at,
            effective_at: at,
            reason: Some(reason.into()),
            witness_set: vec![],
            persist_row_hash: String::new(),
        })
    };
    let (p, set) = membership_payload(&removal("left without notice"), None).expect("removal");
    assert_eq!(open(&p, &set)[0].value, t("left without notice"));
    let (p, set) = membership_payload(&removal("3"), None).expect("coded");
    assert!(set.is_empty());
    assert_eq!(p.get_text("reason"), Some(&Value::Uint(3)));
}

/// C19: a `self` row's disclosure is sealed at rest under a content DEK
/// (its self-retention grant on the at-rest grant table), held at the
/// envelope's own address, and opens to its digest; the bytes plane holds no
/// plain copy. The author's withdrawal tombstones the digest and the
/// envelope, and the bytes are gone.
async fn sealed_body<D>(d: &D)
where
    D: crate::federation::blob_admit::BlobWriteStore,
{
    use crate::ask::disclosures::{
        cut_if_withdrawn, held_disclosures, keep_set, Cut, KeepOutcome, Presenter,
    };
    use ciris_verify_core::edition2::{identity_ref, row_ref, sign_row_statement};
    let key = ciris_crypto::composite::CompositeSigningKey::from_seeds(&[0x44; 32], &[0x11; 32]);
    let probe = sign_row_statement(
        &key,
        "urn:ietf:params:oauth:ckt:sha-256:x",
        "urn:ietf:params:oauth:ckt:sha-256:x",
        "scores",
        "device:label",
        &Value::Map(vec![(t("asserted_at"), Value::Uint(1))]),
        vec![],
    )
    .unwrap();
    let me = identity_ref(&crate::ask::rows::decode_statement(&probe).unwrap().kid);
    // The signer's own key record, held: a row is presented from the
    // statements whose signer is proven a key of its issuer.
    hold_record_of(d, &key, &me).await;
    let note = "a note about the self";
    let chat = ciris_verify_core::namespace_match::family_id("chat:*");
    let payload = Value::Map(vec![
        (t("asserted_at"), Value::Uint(5_000)),
        (t("author"), t(&me)),
        (t("cohort_scope"), t("self")),
        (t("body"), Value::Map(vec![(t("note"), t(note))])),
    ]);
    let (sealed, set) = erasable::seal(&payload, &["body.note"]).unwrap();
    let st = sign_row_statement(&key, &me, &me, "scores", &chat, &sealed, vec![]).unwrap();
    let a = crate::ask::rows::decode_statement(&st).unwrap();
    let row = a.row_id;
    d.put_edition2_statement(&a).await.unwrap();

    let out = keep_set(d, &row, &set, Presenter::Local).await.unwrap();
    assert!(
        matches!(out, KeepOutcome::Kept { sealed: true, ref stored, .. } if stored.len() == 1),
        "{out:?}"
    );
    let digest = set.digests()[0];
    assert!(
        !d.has_blob(&digest).await.unwrap(),
        "no plain copy at the digest"
    );
    let address = d
        .disclosure_seal_of(&digest)
        .await
        .unwrap()
        .expect("sealed envelope recorded");
    let Some(crate::federation::BlobBody::Inline(env)) = d.get_blob(&address).await.unwrap() else {
        panic!("the envelope is held");
    };
    assert!(
        !env.windows(note.len()).any(|w| w == note.as_bytes()),
        "the envelope carries no plain note"
    );
    let held = held_disclosures(d, &row, &sealed).await.unwrap();
    assert_eq!(held, set, "it opens to its digest");

    // C27: served to no peer, the row's own self included, even one the
    // Kernel places in the row's audience: being a holder is not being a
    // reader until the recipients' content grants exist.
    let in_audience = crate::ask::audience::may_receive(d, &row, &me)
        .await
        .unwrap();
    assert_eq!(
        in_audience,
        crate::ask::audience::MayReceive::Yes,
        "the peer is in the row's audience"
    );
    assert_eq!(
        crate::ask::disclosures::fetch(d, &me, &row).await.unwrap(),
        crate::ask::disclosures::Fetched::NotHeld
    );

    // From here the rows are written at the store, below the door, in a
    // shape no door admits (a `community` scope naming no community): they
    // are read as stored. The rule that a row is read from its proven
    // statements is witnessed on door-admitted rows elsewhere.
    crate::ask::voice_gate::fixture_voices_as_stored(async {
    // C26: a community row's disclosures are cut for an admitted notice.
    let c_payload = Value::Map(vec![
        (t("asserted_at"), Value::Uint(5_500)),
        (t("author"), t(&me)),
        (t("cohort_scope"), t("community")),
        (
            t("body"),
            Value::Map(vec![(t("note"), t("a community note"))]),
        ),
    ]);
    let (c_sealed, c_set) = erasable::seal(&c_payload, &["body.note"]).unwrap();
    let c_st = sign_row_statement(&key, &me, &me, "scores", &chat, &c_sealed, vec![]).unwrap();
    let c_row = crate::ask::rows::decode_statement(&c_st).unwrap().row_id;
    d.put_edition2_statement(&crate::ask::rows::decode_statement(&c_st).unwrap())
        .await
        .unwrap();
    assert!(matches!(
        keep_set(d, &c_row, &c_set, Presenter::Local).await.unwrap(),
        KeepOutcome::Kept { sealed: false, .. }
    ));
    let notice_id = "ab".repeat(32);
    let cut = crate::ask::disclosures::cut_disclosures_for(
        d,
        &c_row,
        &crate::ask::disclosures::CutAct::Notice {
            notice_id: &notice_id,
            legal_basis: "community_standards",
            claimant: &me,
        },
        "node",
        chrono::Utc::now(),
    )
    .await
    .unwrap();
    assert!(
        matches!(cut, Cut::Tombstoned { ref by, deleted: 1, .. } if *by == notice_id),
        "{cut:?}"
    );
    assert!(held_disclosures(d, &c_row, &c_sealed).await.unwrap().is_empty());
    assert!(d
        .purge_tombstoned("blob", &hex::encode(c_set.digests()[0]))
        .await
        .unwrap()
        .is_some());

    // The author's withdrawal.
    let w = Value::Map(vec![
        (t("asserted_at"), Value::Uint(6_000)),
        (t("author"), t(&me)),
        (t("refs"), Value::Map(vec![(t("target"), row_ref(&row.0))])),
    ]);
    let ws = sign_row_statement(&key, &me, &me, "withdraws", &chat, &w, vec![]).unwrap();
    d.put_edition2_statement(&crate::ask::rows::decode_statement(&ws).unwrap())
        .await
        .unwrap();
    let cut = crate::ask::own_copy::with_device_keys(
        Some(Default::default()),
        cut_if_withdrawn(d, &row, "node", chrono::Utc::now()),
    )
    .await
    .unwrap();
    assert!(
        matches!(cut, Cut::Tombstoned { deleted: 1, ref digests, .. } if digests == &vec![digest]),
        "{cut:?}"
    );
    assert!(held_disclosures(d, &row, &sealed).await.unwrap().is_empty());
    assert!(d.get_blob(&address).await.unwrap().is_none());
    for x in [digest, address] {
        assert!(d
            .purge_tombstoned("blob", &hex::encode(x))
            .await
            .unwrap()
            .is_some());
    }
    assert_eq!(
        keep_set(d, &row, &set, Presenter::Local).await.unwrap(),
        KeepOutcome::Withdrawn
    );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn i2610_sqlite_a_self_rows_disclosure_is_sealed_at_rest() {
    let p = person(0x94).await;
    on_backend!(p.engine, b => sealed_body(b.as_ref()).await);
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn i2610_postgres_a_self_rows_disclosure_is_sealed_at_rest() {
    let Some(dsn) = crate::test_pg::isolated_dsn() else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let node = Engine::with_signer_pre_genesis(signer_of(0x95), &dsn)
        .await
        .expect("pg engine");
    node.set_local_device_keys(Default::default())
        .await
        .expect("the sweep the keys start");
    sealed_body(node.postgres_backend().expect("postgres").as_ref()).await;
}

/// A withdrawal held at the store, with no cut run at its admission, is cut
/// by the withdrawal sweep: the row's disclosures are held before it and gone
/// after it.
async fn withdrawal_sweep_body<D>(d: &D, e: &Engine)
where
    D: crate::federation::blob_admit::BlobWriteStore,
{
    // The rows are written at the store, below the door, under a key the
    // fixture holds the record of: they are read as stored.
    crate::ask::voice_gate::fixture_voices_as_stored(withdrawal_sweep_inner(d, e)).await;
}

async fn withdrawal_sweep_inner<D>(d: &D, e: &Engine)
where
    D: crate::federation::blob_admit::BlobWriteStore,
{
    use crate::ask::disclosures::{held_disclosures, keep_set, Presenter};
    use ciris_verify_core::edition2::{identity_ref, row_ref, sign_row_statement};
    let key = ciris_crypto::composite::CompositeSigningKey::from_seeds(&[0x46; 32], &[0x13; 32]);
    let probe = sign_row_statement(
        &key,
        "urn:ietf:params:oauth:ckt:sha-256:x",
        "urn:ietf:params:oauth:ckt:sha-256:x",
        "scores",
        "device:label",
        &Value::Map(vec![(t("asserted_at"), Value::Uint(1))]),
        vec![],
    )
    .unwrap();
    let me = identity_ref(&crate::ask::rows::decode_statement(&probe).unwrap().kid);
    hold_record_of(d, &key, &me).await;
    let chat = ciris_verify_core::namespace_match::family_id("chat:*");
    let payload = Value::Map(vec![
        (t("asserted_at"), Value::Uint(5_000)),
        (t("author"), t(&me)),
        (t("cohort_scope"), t("self")),
        (
            t("body"),
            Value::Map(vec![(t("note"), t("a note to sweep"))]),
        ),
    ]);
    let (sealed, set) = erasable::seal(&payload, &["body.note"]).unwrap();
    let st = sign_row_statement(&key, &me, &me, "scores", &chat, &sealed, vec![]).unwrap();
    let a = crate::ask::rows::decode_statement(&st).unwrap();
    let row = a.row_id;
    d.put_edition2_statement(&a).await.unwrap();
    assert!(
        matches!(
            keep_set(d, &row, &set, Presenter::Local).await.unwrap(),
            KeepOutcome::Kept { .. }
        ),
        "withdrawal sweep: the disclosures are kept"
    );
    let w = Value::Map(vec![
        (t("asserted_at"), Value::Uint(6_000)),
        (t("author"), t(&me)),
        (t("refs"), Value::Map(vec![(t("target"), row_ref(&row.0))])),
    ]);
    let ws = sign_row_statement(&key, &me, &me, "withdraws", &chat, &w, vec![]).unwrap();
    d.put_edition2_statement(&crate::ask::rows::decode_statement(&ws).unwrap())
        .await
        .unwrap();
    assert_eq!(
        held_disclosures(d, &row, &sealed).await.unwrap(),
        set,
        "withdrawal sweep: nothing is cut before the sweep runs"
    );
    let swept = e.withdrawal_sweep().await.expect("sweep");
    let read = swept.read;
    assert!(read >= 1, "withdrawal sweep: the withdrawal is read");
    assert!(
        held_disclosures(d, &row, &sealed).await.unwrap().is_empty(),
        "withdrawal sweep: the sweep cuts what the withdrawal takes"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_the_withdrawal_sweep_cuts_a_held_withdrawal() {
    let p = person(0x96).await;
    on_backend!(p.engine, b => withdrawal_sweep_body(b.as_ref(), &p.engine).await);
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_the_withdrawal_sweep_cuts_a_held_withdrawal() {
    let Some(dsn) = crate::test_pg::isolated_dsn() else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let node = Engine::with_signer_pre_genesis(signer_of(0x97), &dsn)
        .await
        .expect("pg engine");
    node.set_local_device_keys(Default::default())
        .await
        .expect("the sweep the keys start");
    withdrawal_sweep_body(node.postgres_backend().expect("postgres").as_ref(), &node).await;
}

/// CC 6.1.5: what an admitted withdrawal drops here is the target family's
/// `descends_on_withdrawal` cell. `bytes_and_words` (a chat row) drops the
/// row's disclosures; `row` (a `config:` row) drops the whole row, keeps
/// the withdrawal and refuses a re-offer (`purge_tombstoned`);
/// `nothing` (a `consent:scope:` row) drops nothing, and a later
/// presentation is still kept. A duty
/// holder's notice reaches the bytes whatever the cell says.
async fn descent_body<D>(d: &D)
where
    D: crate::federation::blob_admit::BlobWriteStore,
{
    use crate::ask::disclosures::{
        cut_disclosures_for, cut_if_withdrawn, descent_of, held_disclosures, keep_set, Cut, CutAct,
        Presenter,
    };
    use crate::federation::namespace::family_table::WithdrawalDescent;
    use ciris_verify_core::edition2::{identity_ref, row_ref, sign_row_statement};
    let key = ciris_crypto::composite::CompositeSigningKey::from_seeds(&[0x45; 32], &[0x12; 32]);
    let probe = sign_row_statement(
        &key,
        "urn:ietf:params:oauth:ckt:sha-256:x",
        "urn:ietf:params:oauth:ckt:sha-256:x",
        "scores",
        "device:label",
        &Value::Map(vec![(t("asserted_at"), Value::Uint(1))]),
        vec![],
    )
    .unwrap();
    let me = identity_ref(&crate::ask::rows::decode_statement(&probe).unwrap().kid);
    // The signer's own key record, held: a row is presented from the
    // statements whose signer is proven a key of its issuer.
    hold_record_of(d, &key, &me).await;
    // From here the rows are written at the store, below the door, in a
    // shape no door admits (a `community` scope naming no community): they
    // are read as stored. The rule that a row is read from its proven
    // statements is witnessed on door-admitted rows elsewhere.
    crate::ask::voice_gate::fixture_voices_as_stored(async {
    for (i, (dimension, want)) in [
        ("chat:*", WithdrawalDescent::BytesAndWords),
        ("config:{scope}", WithdrawalDescent::Row),
        // CC 2.7.10: the statement stays, though the Kernel's table says `row`
        ("session:{kind}", WithdrawalDescent::BytesAndWords),
        ("holon:stake", WithdrawalDescent::BytesAndWords),
        ("consent:scope:{kind}", WithdrawalDescent::Nothing),
    ]
    .into_iter()
    .enumerate()
    {
        let family = ciris_verify_core::namespace_match::family_id(dimension);
        let at = 7_000 + 100 * i as u64;
        let payload = Value::Map(vec![
            (t("asserted_at"), Value::Uint(at)),
            (t("author"), t(&me)),
            (t("cohort_scope"), t("community")),
            (
                t("body"),
                Value::Map(vec![(t("note"), t(&format!("a note on {dimension}")))]),
            ),
        ]);
        let (sealed, set) = erasable::seal(&payload, &["body.note"]).unwrap();
        let st = sign_row_statement(&key, &me, &me, "scores", &family, &sealed, vec![]).unwrap();
        let row = crate::ask::rows::decode_statement(&st).unwrap().row_id;
        d.put_edition2_statement(&crate::ask::rows::decode_statement(&st).unwrap())
            .await
            .unwrap();
        assert_eq!(descent_of(d, &row).await.unwrap(), want, "{dimension}");
        assert!(
            matches!(
                keep_set(d, &row, &set, Presenter::Local).await.unwrap(),
                KeepOutcome::Kept { .. }
            ),
            "{dimension}"
        );
        let w = Value::Map(vec![
            (t("asserted_at"), Value::Uint(at + 50)),
            (t("author"), t(&me)),
            (t("refs"), Value::Map(vec![(t("target"), row_ref(&row.0))])),
        ]);
        let ws = sign_row_statement(&key, &me, &me, "withdraws", &family, &w, vec![]).unwrap();
        d.put_edition2_statement(&crate::ask::rows::decode_statement(&ws).unwrap())
            .await
            .unwrap();
        assert!(
            crate::ask::disclosures::admitted_withdrawal(d, &row)
                .await
                .unwrap()
                .is_some(),
            "{dimension}: the withdrawal is admitted"
        );
        let cut = crate::ask::own_copy::with_device_keys(
            Some(Default::default()),
            cut_if_withdrawn(d, &row, "node", chrono::Utc::now()),
        )
        .await
        .unwrap();
        if want == WithdrawalDescent::Nothing {
            assert_eq!(cut, Cut::Stands, "{dimension}");
            assert_eq!(
                held_disclosures(d, &row, &sealed).await.unwrap(),
                set,
                "{dimension}: nothing is dropped"
            );
            assert!(
                matches!(
                    keep_set(d, &row, &set, Presenter::Local).await.unwrap(),
                    KeepOutcome::Kept { .. }
                ),
                "{dimension}: a later presentation is kept"
            );
            // A duty holder's notice reaches the bytes whatever the cell.
            let notice_id = "ef".repeat(32);
            let cut = cut_disclosures_for(
                d,
                &row,
                &CutAct::Notice {
                    notice_id: &notice_id,
                    legal_basis: "community_standards",
                    claimant: &me,
                },
                "node",
                chrono::Utc::now(),
            )
            .await
            .unwrap();
            assert!(
                matches!(cut, Cut::Tombstoned { deleted: 1, .. }),
                "{dimension}: {cut:?}"
            );
            assert!(held_disclosures(d, &row, &sealed).await.unwrap().is_empty());
        } else if want == WithdrawalDescent::Row {
            // The whole row goes with its disclosures; the withdrawal stays
            // as the record, and a re-offer is refused under the tombstone.
            assert!(
                matches!(
                    cut,
                    Cut::Dropped {
                        deleted: 1,
                        statements: 1,
                        ..
                    }
                ),
                "{dimension}: {cut:?}"
            );
            assert!(held_disclosures(d, &row, &sealed).await.unwrap().is_empty());
            assert!(
                matches!(
                    crate::ask::rows::load_row(d, &row).await.unwrap(),
                    crate::ask::rows::Loaded::Absent
                ),
                "{dimension}: the read no longer returns the row"
            );
            assert!(d.edition2_voices(&row).await.unwrap().is_empty());
            let w_row = crate::ask::rows::decode_statement(&ws).unwrap().row_id;
            assert_eq!(
                d.edition2_voices(&w_row).await.unwrap().len(),
                1,
                "{dimension}: the withdrawal stays"
            );
            assert!(d
                .purge_tombstoned("attestation", &row.hex())
                .await
                .unwrap()
                .is_some());
            let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
            let refused = crate::ask::admit::admit(
                d,
                &st,
                Some(&row.0),
                &crate::ask::admit::NothingConcluded,
                now,
            )
            .await;
            assert!(
                matches!(
                    refused,
                    Err(crate::federation::Error::MalformedRow { reason, ref message, .. })
                        if reason == "purge_tombstoned" && message.contains("a withdrawal stands")
                ),
                "{dimension}: a re-offer is refused: {refused:?}"
            );
            assert!(d.edition2_voices(&row).await.unwrap().is_empty());
        } else {
            assert!(
                matches!(cut, Cut::Tombstoned { deleted: 1, .. }),
                "{dimension}: {cut:?}"
            );
            assert!(held_disclosures(d, &row, &sealed).await.unwrap().is_empty());
            assert_eq!(
                keep_set(d, &row, &set, Presenter::Local).await.unwrap(),
                KeepOutcome::Withdrawn,
                "{dimension}"
            );
            assert_eq!(
                d.edition2_voices(&row).await.unwrap().len(),
                1,
                "{dimension}: the signed statement stays"
            );
        }
    }
    })
    .await;
}

/// The families whose signed statement stays when a row is withdrawn (CC
/// 2.7.10: a later row is read through the one it names): the Kernel's table
/// reads each as `bytes_and_words`, so only their bytes go.
#[test]
fn the_families_a_later_row_reads_through_keep_their_statement() {
    use ciris_kernel5::erasure;
    for pattern in [
        "accord:*",
        "accord:lifecycle",
        "admission:unit",
        "agent_files:{kind}:{platform_or_target}",
        "census:expected_active",
        "evidence:{suite}:{kind}:{cell}:{prefix}",
        "hardware_custody:{platform}",
        "holon:claim",
        "holon:stake",
        "ledger:checkpoint:{unit}:{version}",
        "ledger:head:{unit}:{version}",
        "ledger:promotion:{version}",
        "licensure:{authority_id}",
        "mesh_config:{key}",
        "provenance:build_manifest:{target}",
        "provenance:build_manifest:{target}:locale:{lang_code}",
        "provenance:file_manifest:{target}",
        "session:{kind}",
        "settlement:*",
    ] {
        let id = ciris_verify_core::namespace_match::family_id(pattern);
        let read = crate::present::audience::registry_pattern(&id);
        assert_eq!(read, pattern, "read back from its family id {id}");
        assert_eq!(
            erasure::descent_of(&read),
            Some(erasure::Descent::BytesAndWords),
            "{pattern}: the statement stays, only the bytes go"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn i2610_sqlite_a_withdrawal_drops_what_its_familys_descent_names() {
    let p = person(0x96).await;
    on_backend!(p.engine, b => Box::pin(descent_body(b.as_ref())).await);
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn i2610_postgres_a_withdrawal_drops_what_its_familys_descent_names() {
    let Some(dsn) = crate::test_pg::isolated_dsn() else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let node = Engine::with_signer_pre_genesis(signer_of(0x97), &dsn)
        .await
        .expect("pg engine");
    node.set_local_device_keys(Default::default())
        .await
        .expect("the sweep the keys start");
    Box::pin(descent_body(
        node.postgres_backend().expect("postgres").as_ref(),
    ))
    .await;
}

/// Found a public room (two founders: a two-signer row) on `node` and `b`'s
/// engine, with every key record held; the founding's two statements, the
/// head and the group, and the directory of keys.
async fn found_two_signer_room(
    node: &Engine,
    a: &Person,
    b: &Person,
    x: &Person,
) -> (
    KeyRecordDirectory,
    Vec<u8>,
    Vec<u8>,
    [u8; 32],
    crate::ask::produce::FoundedRoom,
) {
    let mut kd = KeyRecordDirectory::new();
    for p in [a, b, x] {
        kd.insert(p.record.clone()).expect("record filed");
        node.put_edition2_statement(&p.record, None)
            .await
            .expect("record");
    }
    let founders: Vec<Founder> = [a, b]
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        })
        .collect();
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "edge",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &[13; 32],
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fa = sign(a, &founded.draft).await;
    let fb = sign(b, &further_voice(&fa, &b.pen).expect("voice")).await;
    let (head, _) = verdict(&fa, &kd);
    for n in [node] {
        n.put_edition2_statement(&fa, None).await.expect("a");
        n.put_edition2_statement(&fb, None).await.expect("b");
    }
    (kd, fa, fb, head, founded)
}

/// Edge's two asks over statements by STATEMENT id and over a disclosure set
/// too large to ride beside its statement.
async fn edge_asks_body(node: &Engine, node_iss: &String, a: &Person, b: &Person, x: &Person) {
    use crate::federation::edition2::receipts::statement_id_of;
    let (kd, fa, fb, head, founded) = found_two_signer_room(node, a, b, x).await;

    // (1) A statement by its id. A message by `a`; `b` is in the room.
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
    let small = Value::Map(vec![(t("text"), t("hello, room"))]);
    let sd = content_row(&a.pen, "chat:message:v1", &small, &facts).expect("row");
    let small_bare = sign(a, &sd.draft).await;
    let small_st = erasable::with_disclosures(&small_bare, &sd.disclosures.disclosures).unwrap();
    node.put_edition2_statement(&small_st, None)
        .await
        .expect("kept");
    let small_id = statement_id_of(&small_bare).expect("statement id");
    let to_b = node
        .statement_for_peer_by_statement(&b.pen.iss, &small_id)
        .await
        .unwrap()
        .expect("a member is sent it");
    assert_eq!(
        verdict(&to_b, &kd).1,
        vec![(Some("text".to_owned()), t("hello, room"))],
        "the member is sent it with its words, as the by-row door sends it"
    );
    let row = RowId::of_statement(&small_bare).expect("row id");
    assert_eq!(
        Some(to_b),
        node.statement_for_peer(&b.pen.iss, &row).await.unwrap(),
        "the same bytes as the by-row door gives the member"
    );
    let stranger = node
        .statement_for_peer_by_statement(&x.pen.iss, &small_id)
        .await
        .unwrap();
    let unknown = node
        .statement_for_peer_by_statement(&b.pen.iss, &[0x5A; 32])
        .await
        .unwrap();
    assert_eq!(
        stranger, None,
        "a peer the row is not placed for is sent none"
    );
    assert_eq!(
        stranger, unknown,
        "and that is the answer for an id not held: no existence oracle"
    );

    // A two-signer row: each statement is served by its own id, not the first.
    let (id_a, id_b) = (statement_id_of(&fa).unwrap(), statement_id_of(&fb).unwrap());
    assert_ne!(id_a, id_b);
    assert_eq!(RowId::of_statement(&fa), RowId::of_statement(&fb));
    for (id, want) in [(id_a, &fa), (id_b, &fb)] {
        let got = node
            .statement_for_peer_by_statement(&b.pen.iss, &id)
            .await
            .unwrap();
        assert_eq!(
            got.as_deref(),
            Some(want.as_slice()),
            "the one statement asked for comes back"
        );
    }

    // (3) A disclosure set over 16 KiB: the statement is served bare, the
    // set is fetched through the disclosure door (`fetch_disclosures`),
    // placed by the Kernel's audience reading; the blob gate
    // (`may_offer_blob`) is not that door: a disclosure's digest names no file
    // row, so it answers `no_file_row` to a member and to a stranger alike.
    let words = "w".repeat(20_000);
    let big_body = Value::Map(vec![(t("text"), t(&words))]);
    let facts2 = ContentFacts {
        asserted_at_ms: 2500,
        ..facts
    };
    let bd = content_row(&a.pen, "chat:message:v1", &big_body, &facts2).expect("big row");
    assert_eq!(bd.disclosures.disclosures.len(), 1);
    let big_bare = sign(a, &bd.draft).await;
    let big_st = erasable::with_disclosures(&big_bare, &bd.disclosures.disclosures).unwrap();
    node.put_edition2_statement(&big_st, None)
        .await
        .expect("kept");
    let big_row = RowId::of_statement(&big_bare).expect("row id");
    let big_id = statement_id_of(&big_bare).expect("statement id");
    let digest: [u8; 32] =
        <sha2::Sha256 as sha2::Digest>::digest(&bd.disclosures.disclosures[0]).into();
    assert!(
        bd.disclosures.disclosures[0].len() > crate::ask::disclosures::PRESENTED_SET_MAX,
        "the set is over 16 KiB"
    );
    for door in 0..2 {
        let served = if door == 0 {
            node.statement_for_peer(&b.pen.iss, &big_row).await.unwrap()
        } else {
            node.statement_for_peer_by_statement(&b.pen.iss, &big_id)
                .await
                .unwrap()
        };
        assert_eq!(
            served.as_deref(),
            Some(big_bare.as_slice()),
            "door {door}: the statement is served without the set"
        );
    }
    assert_eq!(
        node.fetch_disclosures(&b.pen.iss, &big_row).await.unwrap(),
        Fetched::Disclosed(bd.disclosures.clone()),
        "a peer in the audience fetches the set"
    );
    assert_eq!(
        node.fetch_disclosures(&x.pen.iss, &big_row).await.unwrap(),
        Fetched::No,
        "a peer outside is not given it"
    );
    let dir = node.federation_directory();
    for peer in [&b.pen.iss, &x.pen.iss] {
        let link = crate::present::k5::copy::LinkFacts {
            attributed: Some(peer.clone()),
            key_matches_row: true,
            announced: false,
            shaping: crate::present::k5::planes::LinkShaping::None,
            wants: crate::present::k5::copy::Want::Bytes,
            whole_size: bd.disclosures.disclosures[0].len() as u64,
        };
        let word =
            crate::ask::blobs::may_offer_blob(dir.as_ref(), node_iss, peer, &digest, &link, true)
                .await
                .expect("asked")
                .word();
        assert_eq!(
            word, "no_file_row",
            "the blob gate does not serve a disclosure: the digest names no file row"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn i2610_sqlite_edge_asks_statements_by_id_and_a_large_set() {
    let (a, b, x) = (person(0xA1).await, person(0xA2).await, person(0xA3).await);
    edge_asks_body(&a.engine, &a.pen.iss, &a, &b, &x).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn i2610_postgres_edge_asks_statements_by_id_and_a_large_set() {
    let Some(dsn) = crate::test_pg::isolated_dsn() else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let (a, b, x) = (person(0xA1).await, person(0xA2).await, person(0xA3).await);
    let node = Engine::with_signer_pre_genesis(a.signer.clone(), &dsn)
        .await
        .expect("pg engine");
    node.set_local_device_keys(Default::default())
        .await
        .expect("the sweep the keys start");
    edge_asks_body(&node, &a.pen.iss, &a, &b, &x).await;
}

/// A key record is federation-readable: it comes back by its statement id to
/// a stranger, as stored; an id not held is still `None`.
async fn key_record_by_id_body(node: &Engine, a: &Person, x: &Person) {
    use crate::federation::edition2::receipts::statement_id_of;
    node.put_edition2_statement(&a.record, None)
        .await
        .expect("record");
    let id = statement_id_of(&a.record).expect("statement id");
    let held = node
        .federation_directory()
        .edition2_statement(&id)
        .await
        .unwrap()
        .expect("held");
    for peer in [&x.pen.iss, &a.pen.iss] {
        assert_eq!(
            node.statement_for_peer_by_statement(peer, &id)
                .await
                .unwrap(),
            Some(held.clone()),
            "a key record is served to any peer, bytes as stored"
        );
    }
    // A genesis bundle voice (a signed object, no row): public.
    crate::federation::edition2::fixture_genesis::install_v2_engine(node)
        .await
        .expect("genesis installed");
    let voices = node
        .federation_directory()
        .edition2_objects(crate::federation::edition2::genesis::GENESIS_BUNDLE_TYP)
        .await
        .unwrap();
    assert!(!voices.is_empty());
    for v in &voices {
        let vid = statement_id_of(v).expect("object statement id");
        assert_eq!(
            node.statement_for_peer_by_statement(&x.pen.iss, &vid)
                .await
                .unwrap()
                .as_ref(),
            Some(v),
            "a bundle voice is public"
        );
    }
    assert_eq!(
        node.statement_for_peer_by_statement(&x.pen.iss, &[0x5B; 32])
            .await
            .unwrap(),
        None,
        "an id not held is none"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn i2610_sqlite_edge_asks_a_key_record_by_statement_id() {
    let (a, x) = (person(0xA4).await, person(0xA5).await);
    key_record_by_id_body(&a.engine, &a, &x).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn i2610_postgres_edge_asks_a_key_record_by_statement_id() {
    let Some(dsn) = crate::test_pg::isolated_dsn() else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let (a, x) = (person(0xA4).await, person(0xA5).await);
    let node = Engine::with_signer_pre_genesis(a.signer.clone(), &dsn)
        .await
        .expect("pg engine");
    node.set_local_device_keys(Default::default())
        .await
        .expect("the sweep the keys start");
    key_record_by_id_body(&node, &a, &x).await;
}

/// v63.5.0 — wait until `node` holds the statement `id`.
async fn until_held(node: &Engine, id: &[u8; 32]) {
    let dir = node.federation_directory();
    for _ in 0..2000 {
        if dir.edition2_statement(id).await.unwrap().is_some() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    }
    panic!("the statement was never held");
}

/// v63.5.0 — the moment between holding a statement and keeping its set is
/// held open (`pause_ms`). A member who asks in that moment is given the words
/// by each serving door, whichever way the statement came in; a stranger is
/// answered as ever, and the late reader's feed does not list the row.
async fn arriving_body(node: &Engine, a: &Person, b: &Person, x: &Person) {
    use crate::federation::edition2::receipts::statement_id_of;
    let (kd, _, _, head, founded) = found_two_signer_room(node, a, b, x).await;
    let pause = |ms| {
        node.arriving
            .pause_ms
            .store(ms, std::sync::atomic::Ordering::SeqCst);
    };
    for (n, door) in (0u64..).zip(["put", "from a peer", "at a feed", "bare, no set"]) {
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &founded.group,
            head: &head,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: 2000 + n,
        };
        let body = Value::Map(vec![(t("text"), t(door))]);
        let d = content_row(&a.pen, "chat:message:v1", &body, &facts).expect("row");
        let bare = sign(a, &d.draft).await;
        let st = erasable::with_disclosures(&bare, &d.disclosures.disclosures).unwrap();
        let (id, row) = (
            statement_id_of(&bare).unwrap(),
            RowId::of_statement(&bare).unwrap(),
        );
        pause(1500);
        let (e, peer, sent) = (
            node.clone(),
            b.pen.iss.clone(),
            if n == 3 { bare.clone() } else { st },
        );
        let putting = tokio::spawn(async move {
            match n {
                1 => {
                    e.apply_replicated_statement_from(&sent, &row.0, &peer)
                        .await
                        .expect("from a peer");
                }
                2 => {
                    let feed = crate::federation::edition2::accord_rescan::FeedPosition {
                        plane: "statements".into(),
                        peer,
                        position: "1".into(),
                    };
                    e.apply_replicated_statement_at_feed(&sent, &row.0, &feed)
                        .await
                        .expect("at a feed");
                }
                _ => {
                    e.put_edition2_statement(&sent, None).await.expect("put");
                }
            }
        });
        until_held(node, &id).await;
        if n == 3 {
            // A statement that came without its set is served at once, bare.
            assert_eq!(
                node.statement_for_peer(&b.pen.iss, &row).await.unwrap(),
                Some(bare),
                "{door}"
            );
            assert!(!putting.is_finished(), "{door}: nobody waited for it");
            putting.await.unwrap();
            continue;
        }
        assert!(node.arriving.holds(&row), "{door}: asked in the moment");
        assert_eq!(
            node.statement_for_peer_by_statement(&x.pen.iss, &id)
                .await
                .unwrap(),
            None,
            "{door}: a stranger is sent none"
        );
        let mut cursor = None;
        loop {
            let (ids, next) = node
                .disclosures_wanted_since(&b.pen.iss, cursor.as_ref(), 64)
                .await
                .unwrap();
            assert!(!ids.contains(&row), "{door}: it is not wanted");
            if next == cursor {
                break;
            }
            cursor = next;
        }
        assert!(node.arriving.holds(&row), "{door}: still the moment");
        let (by_row, by_id, set) = tokio::join!(
            node.statement_for_peer(&b.pen.iss, &row),
            node.statement_for_peer_by_statement(&b.pen.iss, &id),
            node.fetch_disclosures(&b.pen.iss, &row),
        );
        let words = vec![(Some("text".to_owned()), t(door))];
        for sent in [by_row, by_id] {
            let sent = sent.unwrap().expect("a member is sent it");
            assert_eq!(verdict(&sent, &kd).1, words, "{door}: with its words");
        }
        assert_eq!(set.unwrap(), Fetched::Disclosed(d.disclosures), "{door}");
        putting.await.unwrap();
        assert!(!node.arriving.holds(&row), "{door}: let go");
    }
    pause(0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_set_being_kept_is_waited_for_sqlite() {
    let (a, b, x) = (person(0xB1).await, person(0xB2).await, person(0xB3).await);
    Box::pin(arriving_body(&a.engine, &a, &b, &x)).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn a_set_being_kept_is_waited_for_postgres() {
    let Some(dsn) = crate::test_pg::isolated_dsn() else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let (a, b, x) = (person(0xB1).await, person(0xB2).await, person(0xB3).await);
    let node = Engine::with_signer_pre_genesis(a.signer.clone(), &dsn)
        .await
        .expect("pg engine");
    node.set_local_device_keys(Default::default())
        .await
        .expect("the sweep the keys start");
    Box::pin(arriving_body(&node, &a, &b, &x)).await;
}

/// v63.5.0 — a message held before its signer's key record keeps its set when
/// the record lands. Once the record is held the row is served with its words,
/// never bare; before, it is carried bare (its signer is not proven here).
#[tokio::test(flavor = "multi_thread")]
async fn a_set_that_waited_for_a_proof_is_waited_for() {
    use crate::federation::edition2::receipts::statement_id_of;
    let (a, b, x) = (person(0xB4).await, person(0xB5).await, person(0xB6).await);
    let (kd, fa, fb, head, founded) = found_two_signer_room(&a.engine, &a, &b, &x).await;
    let node = &x.engine;
    for st in [&a.record, &fa, &fb] {
        node.put_edition2_statement(st, None).await.expect("held");
    }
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
    let body = Value::Map(vec![(t("text"), t("early"))]);
    let d = content_row(&b.pen, "chat:message:v1", &body, &facts).expect("row");
    let bare = sign(&b, &d.draft).await;
    let st = erasable::with_disclosures(&bare, &d.disclosures.disclosures).unwrap();
    let (id, row) = (
        statement_id_of(&bare).unwrap(),
        RowId::of_statement(&bare).unwrap(),
    );
    // It comes bare, then with its words from nobody known, then from a member:
    // only a member's set is kept, and no earlier copy keeps that one out.
    let waiting = node.awaiting_proof_len();
    node.apply_replicated_statement(&bare, &row.0)
        .await
        .expect("held");
    node.apply_replicated_statement(&st, &row.0)
        .await
        .expect("held");
    assert_eq!(
        node.awaiting_proof_len(),
        waiting + 1,
        "the copy with the words takes the bare one's place"
    );
    for _ in 0..2 {
        node.apply_replicated_statement_from(&st, &row.0, &a.pen.iss)
            .await
            .expect("held");
        assert_eq!(node.awaiting_proof_len(), waiting + 2, "a member's copy");
    }
    // Not provable yet: carried bare, and nobody is kept waiting.
    assert_eq!(
        node.statement_for_peer(&a.pen.iss, &row).await.unwrap(),
        Some(bare)
    );

    node.arriving
        .pause_ms
        .store(1000, std::sync::atomic::Ordering::SeqCst);
    let (e, record) = (node.clone(), b.record.clone());
    let landing = tokio::spawn(async move {
        e.put_edition2_statement(&record, None)
            .await
            .expect("record");
    });
    // From here on the signer is provable; the message's steps run later.
    until_held(node, &statement_id_of(&b.record).unwrap()).await;
    // A peer that goes away while the steps run takes none of them with it.
    let gone = tokio::time::timeout(
        std::time::Duration::from_millis(100),
        node.statement_for_peer(&a.pen.iss, &row),
    );
    assert!(gone.await.is_err(), "it went away in the moment");
    let mut asked = 0;
    let sent = loop {
        asked += 1;
        assert!(asked < 5000, "the row is never served");
        if let Some(s) = node
            .statement_for_peer_by_statement(&a.pen.iss, &id)
            .await
            .unwrap()
        {
            break s;
        }
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    };
    assert_eq!(
        verdict(&sent, &kd).1,
        vec![(Some("text".to_owned()), t("early"))],
        "the first time it is served, it is served with its words"
    );
    landing.await.unwrap();
}
