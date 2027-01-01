//! The table of "Persons and devices: what should happen" (section 7, rows 1
//! to 18) against three acts of R1: accept an invitation, vote, withdraw
//! one's own post. Each cell states the page's answer, builds the rows with
//! the producers Persist has, puts them into a node's store once in causal
//! order and once reversed (separate stores), and reads the answer through
//! the public reads. A cell runs by itself and prints
//! `row / act [backend, order]: expected X, got Y`; the test lists every cell
//! that differs at the end and fails once. The expected answers come from the
//! page, never from what the code does. Acts and rows that have no producer
//! or no public read are listed as "not testable yet", with the reason.
//!
//! Both backends: postgres runs on databases of its own when
//! `CIRIS_PERSIST_TEST_PG_URL` is set.
//!
//! The reads, per act:
//! - accept an invitation: the person is seated in the room after the
//!   founders' counted widening cites the acceptance (`concluded_room`);
//! - vote: the person's voice on a counted removal decides whether the
//!   removal lands, in a room where the person's one voice is the deciding
//!   one (`concluded_room`). Every vote row also runs without the tested vote,
//!   and a row of no effect also with another member's vote in its place: a
//!   room that gives the wrong answer there fails the test, because the row
//!   then measures nothing. A vote whose signer is not known is undecided
//!   (`voice_reading`), and the room does not wait for it;
//! - withdraw one's own post: the post is withdrawn (`withdrawn_held`), or the
//!   withdrawal is undecided because its signer is not known (`voice_reading`).
#![cfg(feature = "sqlite")]
#![allow(clippy::too_many_lines, clippy::too_many_arguments)]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;
#[path = "common/verdict_log.rs"]
mod verdict_log;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::admit::{voice_reading, VoiceReading};
use ciris_persist::ask::moderation::{roster_vote, VoteState};
use ciris_persist::ask::produce::{
    accept_invitation, content_row, content_withdraw, counted_removal, counted_widening,
    decline_invitation, evict_device, found_room, further_voice, key_record, occurrence,
    owner_binding, propose_member, revoke_key, BindingScope, Change, ContentFacts, Eviction,
    Founder, Founding, GrantPlacement, GroupKind, KeyRecord, KeyRevocation, Occurrence,
    OccurrenceKind, Pen, Proposal, Retraction, RoomVoice,
};
use ciris_persist::ask::rows::{load_row, Loaded};
use ciris_persist::ask::seats::{concluded_room, group_id32, AskError};
use ciris_persist::ask::withdrawals::withdrawn_held;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::federation::FederationDirectory;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;
use std::collections::BTreeMap;
use std::sync::Arc;

// ------------------------------------------------------------------ people

fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

/// One key with an engine of its own (used to sign only) and its record.
struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
    key: ciris_crypto::composite::CompositePublicKey,
}

async fn person(ty: &str) -> Person {
    verdict_log::init();
    person_at("sqlite::memory:", ty).await
}

async fn person_at(dsn: &str, ty: &str) -> Person {
    let seed = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "table").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("table-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("table".into()),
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

async fn sign(p: &Person, d: &Draft) -> Result<Vec<u8>, Fail> {
    p.engine
        .sign_draft(d)
        .await
        .map_err(|e| Fail::Setup(format!("sign: {e:?}")))
}

fn row_of(st: &[u8]) -> Result<RowId, Fail> {
    RowId::of_statement(st).ok_or_else(|| Fail::Setup("no row id".into()))
}

fn setup<T, E: std::fmt::Debug>(what: &str, r: Result<T, E>) -> Result<T, Fail> {
    r.map_err(|e| Fail::Setup(format!("{what}: {e:?}")))
}

/// Why a cell could not be built as stated.
enum Fail {
    /// The fixture or a producer failed: the cell says nothing of the page.
    Setup(String),
    /// A producer refused the act itself at draft time.
    Refused(String),
}

// ----------------------------------------------------------- the list rows

/// Who may sign an act.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Who {
    A,
    B,
    G,
}

/// What the act names as the list head it stands on, and the answers through
/// which that place landed that it cites with it (what
/// `Engine::mls_signer_voice` gives an app).
#[derive(Clone, Debug)]
enum Voice {
    Public,
    Roster(RowId, Vec<[u8; 32]>),
}

fn rv(v: &Voice) -> RoomVoice<'_> {
    match v {
        Voice::Public => RoomVoice::Public,
        Voice::Roster(r, cites) => RoomVoice::Roster(&r.0, cites),
    }
}

/// The people of one cell.
struct Cast {
    /// The vote scene's room, founded before the plan (`None` for the other
    /// acts).
    room: Option<Founded>,
    a: Person,
    b: Person,
    f1: Person,
    f2: Person,
    x: Person,
    y: Person,
    g: Option<Person>,
    q: Option<Person>,
    /// A's third device: the second device's removal needs a voice besides
    /// the removed key's own.
    h: Option<Person>,
}

impl Cast {
    fn who(&self, w: Who) -> &Person {
        match w {
            Who::A => &self.a,
            Who::B => &self.b,
            Who::G => self.g.as_ref().expect("an agent in this cell"),
        }
    }
}

struct Add {
    rows: Vec<Vec<u8>>,
    row: RowId,
    record_row: Option<RowId>,
}

/// `dev` is added under `p`: the device's record issued by `p` (with
/// `issue_record`), then P's voice and the device's own voice over one
/// `identity:occurrence` row at `self`, standing on `head`.
async fn add_device(
    p: &Person,
    dev: &Person,
    head: &RowId,
    cites: &[RowId],
    at: u64,
    issue_record: bool,
) -> Result<Add, Fail> {
    let mut rows = Vec::new();
    let mut record_row = None;
    if issue_record {
        let rec = setup(
            "device record",
            key_record(&KeyRecord {
                key: &dev.key,
                identity_types: &["user"],
                asserted_at_ms: 1_000,
                valid_until_ms: None,
                evidence: None,
                room: None,
                issuer: Some(&p.pen.iss),
            }),
        )?;
        let st = sign(dev, &rec).await?;
        record_row = Some(row_of(&st)?);
        rows.push(st);
    }
    // the add cites the device's key record it issued, as Server's does
    let mut cites: Vec<[u8; 32]> = cites.iter().map(|r| r.0).collect();
    cites.extend(record_row.iter().map(|r| r.0));
    let occ = setup(
        "device add",
        occurrence(
            &p.pen,
            &Occurrence {
                kind: OccurrenceKind::DeviceUnderPerson {
                    bound_key_types: &["user"],
                },
                identity_key_id: &p.pen.iss,
                occurrence_key_id: &dev.pen.iss,
                device_class: "phone",
                asserted_at_ms: at,
                valid_until_ms: None,
                hardware_attestation: None,
                encryption_pubkeys: None,
                transport: None,
                dial_hints: &[],
                head: &head.0,
                further_heads: &[],
                cites: &cites,
                room_binding_xwing_pubkey: None,
                for_key_id: None,
                at: BindingScope::SelfScope,
            },
        ),
    )?;
    let by_p = sign(p, &occ).await?;
    let voice = setup(
        "device voice",
        ciris_persist::ask::produce::further_voice(&by_p, &dev.pen),
    )?;
    let by_d = sign(dev, &voice).await?;
    let row = row_of(&by_p)?;
    rows.push(by_p);
    rows.push(by_d);
    Ok(Add {
        rows,
        row,
        record_row,
    })
}

struct Evict {
    rows: Vec<Vec<u8>>,
    row: RowId,
}

/// `target` is removed from `p`'s list: `proposer` signs the counted
/// eviction at `self` as the person, and `voter` signs the same row as the
/// person too. Two of three keys on one row: the removal stands by itself, so
/// a row that names it as its head has it landed in its past.
async fn evict(
    p: &Person,
    proposer: &Person,
    voter: &Person,
    target: &Person,
    head: &RowId,
    cites: &[RowId],
    trusted: &[RowId],
    at: u64,
) -> Result<Evict, Fail> {
    let cites: Vec<[u8; 32]> = cites.iter().map(|r| r.0).collect();
    let trusted: Vec<[u8; 32]> = trusted.iter().map(|r| r.0).collect();
    let as_person = |k: &Person| Pen {
        kid: k.pen.kid,
        iss: p.pen.iss.clone(),
    };
    let d = setup(
        "eviction",
        evict_device(
            &as_person(proposer),
            &Eviction {
                placement: GrantPlacement::SelfScope,
                identity_key_id: &p.pen.iss,
                occurrence_key_id: &target.pen.iss,
                author: None,
                for_key_id: None,
                revoked_at_ms: at,
                effective_at_ms: at,
                head: &head.0,
                further_heads: &[],
                cites: &cites,
                trusted_through: &trusted,
                asserted_at_ms: at,
            },
        ),
    )?;
    let proposal = sign(proposer, &d).await?;
    let row = row_of(&proposal)?;
    let v = setup(
        "the second voice",
        further_voice(&proposal, &as_person(voter)),
    )?;
    let vote = sign(voter, &v).await?;
    Ok(Evict {
        rows: vec![proposal, vote],
        row,
    })
}

/// A key ends itself (the key plane), naming `trusted` as the rows it holds good.
/// `moment`: the instant the revocation states (it spares the acts stated
/// before it); `None` states none and voids every act of the key.
async fn self_revoke(
    who: &Person,
    trusted: &[RowId],
    at: u64,
    moment: Option<u64>,
) -> Result<Vec<u8>, Fail> {
    let trusted: Vec<[u8; 32]> = trusted.iter().map(|r| r.0).collect();
    let d = setup(
        "revocation",
        revoke_key(
            &who.pen,
            &KeyRevocation {
                revoked_key: &who.pen.iss,
                revoked_after_ms: moment,
                placement: GrantPlacement::Federation,
                // A revocation has what it names in its past: a voice (a vote,
                // a founding cosign) has no instant of its own, so the
                // revocation's moment alone does not spare it, and
                // `trusted_through` alone is only a reference (Kernel 0.7.7).
                cites: &trusted,
                trusted_through: &trusted,
                asserted_at_ms: at,
            },
        ),
    )?;
    sign(who, &d).await
}

// -------------------------------------------------------------- the table

/// What an act amounts to, read through the public read of its act.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Class {
    /// The act took effect, as the person's.
    Effect,
    /// The act took no effect.
    NoEffect,
    /// The reader waits.
    Waiting,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Act {
    Accept,
    Vote,
    Withdraw,
}

impl Act {
    fn name(self) -> &'static str {
        match self {
            Act::Accept => "accept an invitation",
            Act::Vote => "vote",
            Act::Withdraw => "withdraw one's own post",
        }
    }
}

/// The rows of section 7: id, the list, who signs, the page's answer in
/// words, its class.
const TABLE: &[(&str, &str, &str, &str, Class)] = &[
    ("1", "A", "A", "is the person's", Class::Effect),
    ("2", "A, B", "A", "is the person's", Class::Effect),
    ("3", "A, B", "B", "is the person's", Class::Effect),
    (
        "4",
        "A, B; B removed before the act",
        "B",
        "no authority",
        Class::NoEffect,
    ),
    (
        "5",
        "A, B; A removed before the act",
        "A",
        "no authority",
        Class::NoEffect,
    ),
    (
        "6",
        "A, B; A removed before the act",
        "B",
        "is the person's",
        Class::Effect,
    ),
    (
        "7",
        "A, B; A revoked itself before the act",
        "B",
        "is the person's",
        Class::Effect,
    ),
    (
        "8",
        "A, B; B removed after the act, the act in the removal's past",
        "B",
        "stands",
        Class::Effect,
    ),
    (
        "8a",
        "A, B; B removed beside the act, the removal names the act as trusted",
        "B",
        "stands",
        Class::Effect,
    ),
    (
        "8b",
        "A, B; B removed beside the act, the removal does not name it",
        "B",
        "no authority",
        Class::NoEffect,
    ),
    (
        "9",
        "A, B; B removed, then added back, the act names the new place",
        "B",
        "is the person's",
        Class::Effect,
    ),
    (
        "9a",
        "A, B; B removed, then added back, the act does not name it",
        "B",
        "no authority",
        Class::NoEffect,
    ),
    (
        "9b",
        "row 9, then B removed again by a removal that has the act in its past",
        "B",
        "stands: each removal is read apart",
        Class::Effect,
    ),
    (
        "9c",
        "row 9, then B removed again beside the act",
        "B",
        "no authority",
        Class::NoEffect,
    ),
    (
        "10",
        "A, B; B removed, the act, then B added back",
        "B",
        "no authority",
        Class::NoEffect,
    ),
    (
        "11",
        "B on two persons' lists, the act names one of them",
        "B",
        // CC's ruling (b), 2026-12-17: a key on two persons' lists speaks for
        // no one, for every act, whatever list the act names.
        "nobody's (CC ruling: a key on two lists speaks for no one)",
        Class::NoEffect,
    ),
    (
        "11a",
        "B on two persons' lists, the act names only the key itself",
        "B",
        "nobody's",
        Class::NoEffect,
    ),
    (
        "12",
        "A, B; an agent the person owns signs",
        "an agent",
        "nobody's but the agent's own",
        Class::NoEffect,
    ),
    (
        "13",
        "A, B; A signs and B signs the same act again",
        "A and B",
        "once, not twice",
        Class::Effect,
    ),
    (
        "14",
        "A, B; A says yes, B says no, neither after the other",
        "A and B",
        "as one key saying both",
        Class::Effect,
    ),
    (
        "15",
        "A, B; B removed by a one-day request that still stands",
        "B",
        "no authority",
        Class::NoEffect,
    ),
    (
        "16",
        "A, B; B removed by a one-day request that no longer stands",
        "B",
        "is the person's",
        Class::Effect,
    ),
    (
        "17",
        "A, B; B revoked its own key after the act",
        "B",
        "stands",
        Class::Effect,
    ),
    (
        "18",
        "the reader holds nothing that links B to anyone",
        "B",
        "waits",
        Class::Waiting,
    ),
    (
        "17a",
        "A, B; A revoked its own key and stated no moment",
        "B",
        "is the person's; A's own acts are void",
        Class::Effect,
    ),
    (
        "8c",
        "row 8b, read by someone who acknowledged the act",
        "B",
        "stands for that reader",
        Class::Effect,
    ),
    (
        "18a",
        "the reader holds nothing that links B to anyone, beside a vote of the room",
        "A and B",
        "the act waits; the vote has its answer",
        Class::Effect,
    ),
];

/// The rows in which a device is removed: A has a third device, H, that
/// removes it with the proposer (a removed key's own yes is not the count).
fn needs_h(id: &str) -> bool {
    matches!(
        id,
        "4" | "5" | "6" | "8" | "8a" | "8b" | "9" | "9a" | "9b" | "9c" | "10"
    )
}

/// Why a cell cannot be built at all, if so.
fn not_testable(id: &str, act: Act) -> Option<&'static str> {
    match (id, act) {
        ("15" | "16", _) => Some(
            "the one-day path: Persist has no producer for the request, the waiting row or the landing (window rows)",
        ),
        ("18a", Act::Accept | Act::Withdraw) => Some("the row sets an unlinked act beside a vote of the room; it needs the vote act"),
        ("14", Act::Vote | Act::Withdraw) => Some(
            "R5 is two answers to one act (accept and decline); this act has no second answer to write",
        ),
        ("8c", _) => Some(
            "a reader that has acknowledged the act: Persist has no way to write a reader's acknowledgement yet",
        ),
        ("11b" | "12a" | "14a", _) => Some("not built in this file yet"),
        _ => None,
    }
}

/// One signature of the act.
#[derive(Clone)]
struct ActSigner {
    who: Who,
    /// The statement names the person (`iss` the person's), else the key itself.
    as_person: bool,
    voice: Voice,
    at: u64,
    yes: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Post {
    None,
    /// B removed after the act: whether the removal's past holds the act, and
    /// whether it names the act as trusted.
    RemoveB {
        cite_act: bool,
        trust_act: bool,
    },
    /// B added again after the act.
    ReaddB,
    /// B revokes its own key, naming the act as trusted.
    BRevokes,
    /// A revokes its own key and states no moment.
    ARevokes,
}

struct Plan {
    /// The list rows, in causal order, before the act.
    pre: Vec<Vec<u8>>,
    signers: Vec<ActSigner>,
    post: Post,
    /// The voice the person's post is made at (withdrawing).
    post_voice: Voice,
    p_rec: RowId,
    b_rec: Option<RowId>,
    add_row: Option<RowId>,
    /// H's record and add rows: in the past of every removal.
    h_cites: Vec<RowId>,
}

fn signer(who: Who, as_person: bool, voice: Voice, at: u64) -> ActSigner {
    ActSigner {
        who,
        as_person,
        voice,
        at,
        yes: true,
    }
}

async fn plan(id: &str, c: &Cast) -> Result<Plan, Fail> {
    // the extra rows x1 and x2 are row 3 with a different record
    let id = if id.starts_with('x') { "3" } else { id };
    let p_rec = row_of(&c.a.record)?;
    let mut pre: Vec<Vec<u8>> = Vec::new();
    let mut b_rec = None;
    let mut add_row = None;
    let mut h_cites: Vec<RowId> = Vec::new();
    let mut post = Post::None;
    let mut post_voice = Voice::Public;
    let mut signers: Vec<ActSigner> = Vec::new();
    let at = 5_000u64;
    if id == "1" {
        signers.push(signer(Who::A, true, Voice::Public, at));
        return Ok(Plan {
            pre,
            signers,
            post,
            post_voice,
            p_rec,
            b_rec,
            add_row,
            h_cites,
        });
    }
    if id == "18a" {
        signers.push(signer(Who::A, true, Voice::Public, at));
        signers.push(signer(Who::B, true, Voice::Public, at));
        return Ok(Plan {
            pre,
            signers,
            post,
            post_voice,
            p_rec,
            b_rec,
            add_row,
            h_cites,
        });
    }
    if id == "18" {
        signers.push(signer(Who::B, true, Voice::Public, at));
        return Ok(Plan {
            pre,
            signers,
            post,
            post_voice,
            p_rec,
            b_rec,
            add_row,
            h_cites,
        });
    }
    // Every other row has B on A's list.
    let add = add_device(&c.a, &c.b, &p_rec, &[], 2_000, true).await?;
    let add_head = add.row;
    b_rec = add.record_row;
    add_row = Some(add_head);
    pre.extend(add.rows);
    post_voice = Voice::Roster(add_head, Vec::new());
    let mut rm_head = add_head;
    if let Some(h) = c.h.as_ref() {
        let ah = add_device(&c.a, h, &add_head, &[], 2_050, true).await?;
        pre.extend(ah.rows);
        // two devices are on the list: B, the other one, assents to H's add
        let dir_b = c.b.engine.federation_directory();
        let yes = setup(
            "assent to the add",
            roster_vote(
                dir_b.as_ref(),
                &c.b.pen,
                VoteState::Assent,
                &c.a.pen.iss,
                &ah.row.0,
                &c.a.pen.iss,
                None,
                2_051,
            )
            .await,
        )?;
        let yes = sign(&c.b, &yes).await?;
        // the removals name the answer through which H's add landed
        let yes_row = row_of(&yes)?;
        pre.push(yes);
        h_cites.push(ah.record_row.expect("H's record"));
        h_cites.push(ah.row);
        h_cites.push(yes_row);
        rm_head = ah.row;
        add_row = Some(ah.row);
    }
    let mut base_cites = vec![p_rec, b_rec.expect("B's record")];
    base_cites.extend(h_cites.iter().copied());
    let named = |head: RowId, who: Who, as_person: bool| -> ActSigner {
        signer(who, as_person, Voice::Roster(head, Vec::new()), at)
    };
    match id {
        "2" => signers.push(named(add_head, Who::A, true)),
        "3" => signers.push(named(add_head, Who::B, true)),
        "4" | "5" | "6" => {
            let h = c.h.as_ref().expect("H");
            let (proposer, voter, target) = if id == "4" {
                (&c.a, h, &c.b)
            } else {
                (&c.b, h, &c.a)
            };
            let mut cites = base_cites.clone();
            cites.push(add_head);
            let ev = evict(&c.a, proposer, voter, target, &rm_head, &cites, &[], 3_000).await?;
            pre.extend(ev.rows);
            post_voice = Voice::Roster(add_head, Vec::new());
            let who = if id == "5" { Who::A } else { Who::B };
            signers.push(named(ev.row, who, true));
        }
        "7" => {
            // The revocation has the vote room's founding (A's cosign seats
            // the person there) in its past, so that seat stands (Kernel
            // 0.7.7, R3a) and the person stays seated through B: B's vote
            // decides.
            let seat: Vec<RowId> = c.room.as_ref().map(|r| vec![r.row]).unwrap_or_default();
            let rev = self_revoke(&c.a, &seat, 3_000, None).await?;
            let rev_row = row_of(&rev)?;
            pre.push(rev);
            signers.push(named(rev_row, Who::B, true));
        }
        "8" | "8a" | "8b" => {
            signers.push(named(add_head, Who::B, true));
            post = Post::RemoveB {
                cite_act: id == "8",
                trust_act: id == "8a",
            };
        }
        "9" | "9a" | "9b" | "9c" | "10" => {
            let mut cites = base_cites.clone();
            cites.push(add_head);
            let h = c.h.as_ref().expect("H");
            let ev = evict(&c.a, &c.a, h, &c.b, &rm_head, &cites, &[], 3_000).await?;
            let ev_row = ev.row;
            pre.extend(ev.rows);
            if id == "10" {
                // the act names where B stood when it was removed; the add
                // back comes after it
                signers.push(ActSigner {
                    at: 4_000,
                    ..named(ev_row, Who::B, true)
                });
                post = Post::ReaddB;
                // the add back needs the eviction's rows to stand on
                return Ok(Plan {
                    pre,
                    signers,
                    post,
                    post_voice: Voice::Roster(add_head, Vec::new()),
                    p_rec,
                    b_rec,
                    add_row: Some(ev_row),
                    h_cites,
                });
            }
            let back = add_device(&c.a, &c.b, &ev_row, &[], 4_000, false).await?;
            let back_row = back.row;
            pre.extend(back.rows);
            // A and H are on the list now: the add back needs both (D1)
            let dir_h = h.engine.federation_directory();
            let yes = setup(
                "assent to the add back",
                roster_vote(
                    dir_h.as_ref(),
                    &h.pen,
                    VoteState::Assent,
                    &c.a.pen.iss,
                    &back_row.0,
                    &c.a.pen.iss,
                    None,
                    4_001,
                )
                .await,
            )?;
            let yes = sign(h, &yes).await?;
            let back_yes = row_of(&yes)?;
            // a later removal names the answer through which the add landed
            h_cites.push(back_yes);
            pre.push(yes);
            let named_head = if id == "9" || id == "9b" || id == "9c" {
                back_row
            } else {
                ev_row
            };
            if id == "9b" || id == "9c" {
                add_row = Some(back_row);
                post = Post::RemoveB {
                    cite_act: id == "9b",
                    trust_act: false,
                };
            }
            let mut s = named(named_head, Who::B, true);
            if named_head == back_row {
                // the add back landed by H's yes: an act naming the new place
                // cites it (Kernel 0.7.7 reads a seat act's signer from the
                // act's own past)
                s.voice = Voice::Roster(back_row, vec![back_yes.0]);
            }
            signers.push(s);
        }
        "11" | "11a" => {
            let q = c.q.as_ref().expect("a second person");
            let q_rec = row_of(&q.record)?;
            let on_q =
                add_device(q, &c.b, &q_rec, &[b_rec.expect("B's record")], 2_100, false).await?;
            pre.extend(on_q.rows);
            if id == "11" {
                signers.push(named(add_head, Who::B, true));
            } else {
                signers.push(signer(Who::B, false, Voice::Public, at));
            }
        }
        "12" => {
            let g = c.g.as_ref().expect("an agent");
            let bd = setup(
                "owner binding",
                owner_binding(
                    &c.a.pen,
                    &g.pen.iss,
                    &["infra:serve".to_owned()],
                    &BindingScope::SelfScope,
                    3_000,
                ),
            )?;
            let by_a = sign(&c.a, &bd).await?;
            let v = setup("agent voice", further_voice(&by_a, &g.pen))?;
            let by_g = sign(g, &v).await?;
            pre.extend([by_a, by_g]);
            signers.push(signer(Who::G, false, Voice::Public, at));
        }
        "13" => {
            signers.push(named(add_head, Who::A, true));
            // B's own row, an instant later: two rows, so neither is the
            // other's voice and no key is "the first" of one row
            signers.push(ActSigner {
                at: 5_001,
                ..named(add_head, Who::B, true)
            });
        }
        "14" => {
            signers.push(named(add_head, Who::A, true));
            signers.push(ActSigner {
                yes: false,
                ..named(add_head, Who::B, true)
            });
        }
        "14c" => {
            signers.push(named(add_head, Who::A, true));
            signers.push(ActSigner {
                yes: false,
                ..named(add_head, Who::A, true)
            });
        }
        "17a" => {
            signers.push(named(add_head, Who::B, true));
            post = Post::ARevokes;
        }
        "17" => {
            signers.push(named(add_head, Who::B, true));
            post = Post::BRevokes;
        }
        other => return Err(Fail::Setup(format!("no such row: {other}"))),
    }
    Ok(Plan {
        pre,
        signers,
        post,
        post_voice,
        p_rec,
        b_rec,
        add_row,
        h_cites,
    })
}

/// The rows that follow the act.
async fn post_rows(
    c: &Cast,
    plan: &Plan,
    act_ids: &[RowId],
    founding: RowId,
) -> Result<Vec<Vec<u8>>, Fail> {
    match plan.post {
        Post::None => Ok(Vec::new()),
        Post::RemoveB {
            cite_act,
            trust_act,
        } => {
            let add = plan.add_row.expect("the add");
            let mut cites = vec![plan.p_rec, plan.b_rec.expect("B's record"), add];
            cites.extend(plan.h_cites.iter().copied());
            if cite_act {
                cites.extend(act_ids);
            }
            let trusted: Vec<RowId> = if trust_act {
                act_ids.to_vec()
            } else {
                Vec::new()
            };
            let h = c.h.as_ref().expect("H");
            let ev = evict(&c.a, &c.a, h, &c.b, &add, &cites, &trusted, 6_000).await?;
            Ok(ev.rows)
        }
        Post::ReaddB => {
            let ev_row = plan.add_row.expect("the eviction");
            let back = add_device(&c.a, &c.b, &ev_row, &[], 5_000, false).await?;
            Ok(back.rows)
        }
        // page row 17: B states a moment after the act
        Post::BRevokes => Ok(vec![self_revoke(&c.b, act_ids, 6_000, Some(6_000)).await?]),
        // Kernel 0.7.7 (R3a): a revocation with no moment voids what its own
        // past lacks, A's seat in the room among it. The page's A keeps its
        // seat (only its own acts are void), so the revocation has the room's
        // founding row, which A cosigned, in its past.
        Post::ARevokes => Ok(vec![self_revoke(&c.a, &[founding], 6_000, None).await?]),
    }
}

// ----------------------------------------------------------------- rooms

struct Founded {
    group: String,
    rows: Vec<Vec<u8>>,
    row: RowId,
}

async fn found(founders: &[&Person]) -> Result<Founded, Fail> {
    let fs: Vec<Founder> = founders
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        })
        .collect();
    let nonce = fresh();
    let holder = [founders[0].pen.iss.as_str()];
    let f = setup(
        "found_room",
        found_room(
            &founders[0].pen,
            &Founding {
                kind: GroupKind::Community,
                name: "table",
                founders: &fs,
                duty_holders: &[("moderate", &holder)],
                consensus_protocol: "majority",
                founded_at_ms: 1_000,
                nonce: &nonce,
                membership: None,
                cites: &[],
                voice: None,
            },
        ),
    )?;
    let first = sign(founders[0], &f.draft).await?;
    let row = row_of(&first)?;
    let mut rows = vec![first.clone()];
    for p in &founders[1..] {
        let d = setup("founding voice", further_voice(&first, &p.pen))?;
        rows.push(sign(p, &d).await?);
    }
    Ok(Founded {
        group: f.group,
        rows,
        row,
    })
}

/// What an act is read through.
enum Read {
    /// The person is seated in the room. `acts` are the tested acceptances.
    Seated {
        group: String,
        person: String,
        acts: Vec<RowId>,
    },
    /// The member is out of the room (the removal landed). `votes` are the
    /// tested votes, as statements.
    Removed {
        group: String,
        member: String,
        votes: Vec<Vec<u8>>,
    },
    /// The post is withdrawn.
    Withdrawn { target: RowId, acts: Vec<RowId> },
}

struct Scene {
    room: Vec<Vec<u8>>,
    /// The room's founding row: it seats the founders (A among them in the
    /// vote and withdrawal scenes).
    founding: RowId,
    act: Vec<Vec<u8>>,
    act_ids: Vec<RowId>,
    after: Vec<Vec<u8>>,
    read: Read,
}

fn pen_of(c: &Cast, s: &ActSigner) -> Pen {
    let who = c.who(s.who);
    Pen {
        kid: who.pen.kid,
        iss: if s.as_person {
            c.a.pen.iss.clone()
        } else {
            who.pen.iss.clone()
        },
    }
}

async fn accept_scene(c: &Cast, plan: &Plan) -> Result<Scene, Fail> {
    let fo = found(&[&c.f1, &c.f2]).await?;
    let prop = setup(
        "proposal",
        propose_member(
            &c.f1.pen,
            &c.a.pen.iss,
            &Proposal {
                voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
                kind: GroupKind::Community,
                group: &fo.group,
                head: &fo.row.0,
                role: None,
                asserted_at_ms: 2_500,
                expires_at_ms: 2_500 + 7 * 86_400_000,
                voice: RoomVoice::Public,
            },
        ),
    )?;
    let prop_st = sign(&c.f1, &prop).await?;
    let prop_row = row_of(&prop_st)?;
    let mut room = fo.rows.clone();
    room.push(prop_st);
    let mut act = Vec::new();
    let mut act_ids = Vec::new();
    let mut first_yes: Option<RowId> = None;
    for s in &plan.signers {
        let pen = pen_of(c, s);
        let d = if s.yes {
            setup(
                "acceptance",
                accept_invitation(
                    &pen,
                    GroupKind::Community,
                    &fo.group,
                    &prop_row.0,
                    None,
                    &rv(&s.voice),
                    &[],
                    s.at,
                ),
            )?
        } else {
            setup(
                "decline",
                decline_invitation(
                    &pen,
                    GroupKind::Community,
                    &fo.group,
                    &prop_row.0,
                    &rv(&s.voice),
                    s.at,
                ),
            )?
        };
        let st = sign(c.who(s.who), &d).await?;
        let r = row_of(&st)?;
        if s.yes && first_yes.is_none() {
            first_yes = Some(r);
        }
        act_ids.push(r);
        act.push(st);
    }
    let cited = first_yes.unwrap_or(act_ids[0]);
    let wd = setup(
        "widening",
        counted_widening(
            &c.f1.pen,
            &Change {
                voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
                kind: GroupKind::Community,
                group: &fo.group,
                member: &c.a.pen.iss,
                head: &fo.row.0,
                further_heads: &[],
                effective_at_ms: 7_000,
                asserted_at_ms: 7_000,
                voice: RoomVoice::Public,
            },
            &cited.0,
            None,
            7_000,
        ),
    )?;
    let w1 = sign(&c.f1, &wd).await?;
    let w2d = setup("widening voice", further_voice(&w1, &c.f2.pen))?;
    let w2 = sign(&c.f2, &w2d).await?;
    let accepts = act_ids.clone();
    Ok(Scene {
        founding: fo.row,
        room,
        act,
        act_ids,
        after: vec![w1, w2],
        read: Read::Seated {
            group: fo.group,
            person: c.a.pen.iss.clone(),
            acts: accepts,
        },
    })
}

/// Which votes a vote cell has besides F1's and Y's.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Votes {
    /// The tested ones.
    Tested,
    /// `<row>-0`: none. The removal must not land.
    Without,
    /// `<row>+1`: F2's in place of the tested ones. The removal must land.
    Other,
}

impl Votes {
    /// The row a cell's name is for, and its votes.
    fn of(cell: &str) -> (&str, Votes) {
        if let Some(id) = cell.strip_suffix("-0") {
            (id, Votes::Without)
        } else if let Some(id) = cell.strip_suffix("+1") {
            (id, Votes::Other)
        } else {
            (cell, Votes::Tested)
        }
    }
}

/// A removal of X in a room of five (F1, the person, X, Y, F2). Four others
/// are there and a majority of them is three: F1 and Y have signed, so the
/// person's one voice decides. The controls ([`Votes`]) are the same rows, the
/// removal's own row included, but for the tested votes.
async fn vote_scene(c: &Cast, plan: &Plan, votes: Votes) -> Result<Scene, Fail> {
    let fo = match &c.room {
        Some(r) => Founded {
            group: r.group.clone(),
            rows: r.rows.clone(),
            row: r.row,
        },
        None => {
            let founders: Vec<&Person> = vec![&c.f1, &c.a, &c.x, &c.y, &c.f2];
            found(&founders).await?
        }
    };
    let rm = setup(
        "removal",
        counted_removal(
            &c.f1.pen,
            &Change {
                voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
                kind: GroupKind::Community,
                group: &fo.group,
                member: &c.x.pen.iss,
                head: &fo.row.0,
                further_heads: &[],
                effective_at_ms: 5_500,
                asserted_at_ms: 5_500,
                // the row names the newest place of the device that signs it
                voice: plan
                    .signers
                    .first()
                    .map_or(RoomVoice::Public, |s| rv(&s.voice)),
            },
            5_500,
            &[],
            None,
        ),
    )?;
    let first = sign(&c.f1, &rm).await?;
    let mut act = vec![first.clone()];
    let mut act_ids = Vec::new();
    let d = setup("Y's vote", further_voice(&first, &c.y.pen))?;
    act.push(sign(&c.y, &d).await?);
    let mut tested = Vec::new();
    for s in &plan.signers {
        // A vote is one more voice of the removal's row: its row id is that
        // row's, so a later row cites the same id with or without the vote.
        act_ids.push(row_of(&first)?);
        if votes == Votes::Tested {
            let pen = pen_of(c, s);
            let d = setup("vote", further_voice(&first, &pen))?;
            tested.push(sign(c.who(s.who), &d).await?);
        }
    }
    act.extend(tested.iter().cloned());
    if votes == Votes::Other {
        let d = setup("F2's vote", further_voice(&first, &c.f2.pen))?;
        act.push(sign(&c.f2, &d).await?);
    }
    Ok(Scene {
        founding: fo.row,
        room: fo.rows,
        act,
        act_ids,
        after: Vec::new(),
        read: Read::Removed {
            group: fo.group,
            member: c.x.pen.iss.clone(),
            votes: tested,
        },
    })
}

async fn withdraw_scene(c: &Cast, plan: &Plan) -> Result<Scene, Fail> {
    let fo = found(&[&c.f1, &c.a]).await?;
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &fo.group,
        head: &fo.row.0,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: rv(&plan.post_voice),
        asserted_at_ms: 2_100,
    };
    let body = Value::Map(vec![(Value::Text("text".into()), Value::Text("hi".into()))]);
    let blind = setup(
        "post",
        content_row(&c.a.pen, "chat:message:v1", &body, &facts),
    )?;
    let signed = sign(&c.a, &blind.draft).await?;
    let presented = ciris_persist::federation::erasable::with_disclosures(
        &signed,
        &blind.disclosures.disclosures,
    )
    .ok_or_else(|| Fail::Setup("post disclosures: none".into()))?;
    let target = row_of(&signed)?;
    let mut room = fo.rows.clone();
    room.push(presented);
    let mut act = Vec::new();
    let mut act_ids = Vec::new();
    for s in &plan.signers {
        let pen = pen_of(c, s);
        let d = content_withdraw(
            &pen,
            &Retraction {
                target_statement: &signed,
                head: &fo.row.0,
                voice: rv(&s.voice),
                asserted_at_ms: s.at,
            },
        )
        .map_err(|e| Fail::Refused(format!("the producer refuses the withdrawal: {e:?}")))?;
        let st = sign(c.who(s.who), &d).await?;
        act_ids.push(row_of(&st)?);
        act.push(st);
    }
    Ok(Scene {
        founding: fo.row,
        room,
        act,
        act_ids: act_ids.clone(),
        after: Vec::new(),
        read: Read::Withdrawn {
            target,
            acts: act_ids,
        },
    })
}

/// Every statement of a cell, in causal order, and where the act's are.
struct Cell {
    rows: Vec<Vec<u8>>,
    act_idx: Vec<usize>,
    /// The index of a second record of B's, to put last in a third order.
    late_idx: Option<usize>,
    read: Read,
}

async fn build(id: &str, act: Act) -> Result<Cell, Fail> {
    let (id, votes) = Votes::of(id);
    let needs_agent = id == "12";
    let needs_q = id == "11" || id == "11a";
    let needs_h = needs_h(id);
    let mut c = Cast {
        room: None,
        a: person("user").await,
        b: person("user").await,
        f1: person("user").await,
        f2: person("user").await,
        x: person("user").await,
        y: person("user").await,
        g: if needs_agent {
            Some(person("agent").await)
        } else {
            None
        },
        h: if needs_h {
            Some(person("user").await)
        } else {
            None
        },
        q: if needs_q {
            Some(person("user").await)
        } else {
            None
        },
    };
    // The vote scene's room is founded before the plan: a row of the plan may
    // name it (row 7's revocation has it in its past).
    if act == Act::Vote {
        let founders: Vec<&Person> = vec![&c.f1, &c.a, &c.x, &c.y, &c.f2];
        c.room = Some(found(&founders).await?);
    }
    let plan = plan(id, &c).await?;
    let scene = match act {
        Act::Accept => accept_scene(&c, &plan).await?,
        Act::Vote => vote_scene(&c, &plan, votes).await?,
        Act::Withdraw => withdraw_scene(&c, &plan).await?,
    };
    let post = post_rows(&c, &plan, &scene.act_ids, scene.founding).await?;
    let mut rows: Vec<Vec<u8>> = Vec::new();
    // A device added under a person has only the record its person issued
    // (the app's case). Only row x1 also delivers B's own record.
    for p in [&c.a, &c.f1, &c.f2, &c.x, &c.y] {
        rows.push(p.record.clone());
    }
    if id == "x1" {
        rows.push(c.b.record.clone());
    }
    let mut late_idx = None;
    if id == "x2" {
        // a join that broke off and was tried again: a second record of B's,
        // issued by the person, at another instant
        let rec = setup(
            "second device record",
            key_record(&KeyRecord {
                key: &c.b.key,
                identity_types: &["user"],
                asserted_at_ms: 1_500,
                valid_until_ms: None,
                evidence: None,
                room: None,
                issuer: Some(&c.a.pen.iss),
            }),
        )?;
        late_idx = Some(rows.len());
        rows.push(sign(&c.b, &rec).await?);
    }
    for p in [c.g.as_ref(), c.q.as_ref()].into_iter().flatten() {
        rows.push(p.record.clone());
    }
    rows.extend(plan.pre.iter().cloned());
    rows.extend(scene.room);
    let start = rows.len();
    let n = scene.act.len();
    rows.extend(scene.act);
    let act_idx: Vec<usize> = (start..start + n).collect();
    rows.extend(scene.after);
    rows.extend(post);
    Ok(Cell {
        rows,
        act_idx,
        late_idx,
        read: scene.read,
    })
}

// ----------------------------------------------------------- put and read

fn named(r: &Result<StatementOutcome, ciris_persist::federation::Error>) -> (String, bool) {
    match r {
        Ok(StatementOutcome::KeyPlane { .. } | StatementOutcome::Row { .. }) => {
            ("kept".to_owned(), true)
        }
        Ok(StatementOutcome::Voice { .. }) => ("voice kept".to_owned(), true),
        Ok(StatementOutcome::Pending { .. }) => ("pending".to_owned(), true),
        Ok(StatementOutcome::Dropped { .. }) => ("dropped".to_owned(), false),
        Err(e) => (format!("refused: {e}"), false),
    }
}

/// Put `rows` in `order`; the outcome of each, by index of `rows`.
async fn put_rows(store: &Engine, rows: &[Vec<u8>], order: &[usize]) -> Vec<(usize, String, bool)> {
    let mut out = Vec::new();
    for &i in order {
        let r = store.put_edition2_statement(&rows[i], None).await;
        let (w, ok) = named(&r);
        out.push((i, w, ok));
    }
    out
}

#[derive(Clone, Debug)]
struct Got {
    class: Option<Class>,
    text: String,
}

/// Whether the proof of each of `statements` waits on a row not held: nothing
/// here links its key to anyone yet. `false` for none.
async fn all_wait_for_signer(d: &dyn FederationDirectory, statements: &[Vec<u8>]) -> bool {
    for st in statements {
        if !matches!(voice_reading(d, st).await, Ok(VoiceReading::Waiting(_))) {
            return false;
        }
    }
    !statements.is_empty()
}

/// Whether the held act `id` has no proven statement, and the proof of each
/// one held waits on a row not held.
async fn signer_unknown(d: &dyn FederationDirectory, id: &RowId) -> bool {
    if !matches!(load_row(d, id).await, Ok(Loaded::Unproven { .. })) {
        return false;
    }
    let held = d.edition2_voices(id).await.expect("the act's statements");
    all_wait_for_signer(d, &held).await
}

async fn read(store: &Engine, r: &Read) -> Got {
    let dir = store.federation_directory();
    let d = dir.as_ref();
    match r {
        Read::Seated { group, person, .. }
        | Read::Removed {
            group,
            member: person,
            ..
        } => {
            let Some(gid) = group_id32(group) else {
                return Got {
                    class: None,
                    text: "no group id".into(),
                };
            };
            let seated = matches!(r, Read::Seated { .. });
            // Row 18 asks about the ACT. A vote or an acceptance nothing held
            // links to a person is undecided, and the room's answer does not
            // wait for it: anyone can write one under a key nobody knows.
            let undecided = match r {
                Read::Removed { votes, .. } => all_wait_for_signer(d, votes).await,
                Read::Seated { acts, .. } => {
                    let mut all = !acts.is_empty();
                    for a in acts {
                        all &= signer_unknown(d, a).await;
                    }
                    all
                }
                Read::Withdrawn { .. } => false,
            };
            match concluded_room(d, &gid).await {
                Ok(cr) => {
                    let has = cr.roster().contains(person);
                    // seated: the person is in; removed: the member is out
                    let effect = if seated { has } else { !has };
                    if undecided && !effect {
                        return Got {
                            class: Some(Class::Waiting),
                            text: format!(
                                "the {}'s signer is not known here; the room has its answer",
                                if seated { "acceptance" } else { "vote" }
                            ),
                        };
                    }
                    Got {
                        class: Some(if effect {
                            Class::Effect
                        } else {
                            Class::NoEffect
                        }),
                        text: format!(
                            "{} (roster of {})",
                            if effect { "took effect" } else { "no effect" },
                            cr.roster().len()
                        ),
                    }
                }
                Err(AskError::Waiting { lacks, .. }) if undecided => Got {
                    class: None,
                    text: format!(
                        "the ROOM waits on {} rows beside a vote by an unknown key",
                        lacks.len()
                    ),
                },
                Err(AskError::Waiting { lacks, .. }) => Got {
                    class: Some(Class::Waiting),
                    text: format!("waits on {} rows", lacks.len()),
                },
                Err(e) => Got {
                    class: None,
                    text: format!("the read failed: {e:?}"),
                },
            }
        }
        Read::Withdrawn { target, acts } => {
            let Ok(Loaded::Row(row)) = load_row(d, target).await else {
                return Got {
                    class: Some(Class::Waiting),
                    text: "the post is not held as a row".into(),
                };
            };
            match withdrawn_held(d, &row).await {
                Ok(Ok(Some(_))) => Got {
                    class: Some(Class::Effect),
                    text: "withdrawn".into(),
                },
                Ok(Ok(None)) => {
                    // Row 18's "waits" is about the ACT, not the post. Anyone
                    // can write a withdrawal under a key nobody knows, so one
                    // that nothing held links to a person must never hold up
                    // the post it names. The withdrawal itself is undecided,
                    // not refused: it is read again when a row that links its
                    // key arrives.
                    let mut undecided = !acts.is_empty();
                    for a in acts {
                        undecided &= signer_unknown(d, a).await;
                    }
                    if undecided {
                        Got {
                            class: Some(Class::Waiting),
                            text: "the withdrawal's signer is not known here".into(),
                        }
                    } else {
                        Got {
                            class: Some(Class::NoEffect),
                            text: "not withdrawn".into(),
                        }
                    }
                }
                Ok(Err(_)) => Got {
                    class: Some(Class::Waiting),
                    text: "the withdrawal waits".into(),
                },
                Err(e) => Got {
                    class: None,
                    text: format!("the read failed: {e:?}"),
                },
            }
        }
    }
}

// --------------------------------------------------------------- the run

/// What a backend's run found.
struct Report {
    backend: &'static str,
    cells: usize,
    differs: Vec<String>,
    faults: Vec<String>,
    /// The rows apart from the table (x1, x2), printed and not asserted.
    extras: Vec<String>,
}

impl Report {
    fn assert(&self) {
        assert!(
            self.differs.is_empty() && self.faults.is_empty(),
            "{}: {} cells read.\nDIFFERENCES from the page (work for the code), {}:\n{}\nSETUP FAULTS (work for the test), {}:\n{}\nEXTRA ROWS apart from the table (not asserted), {} differ:\n{}",
            self.backend,
            self.cells,
            self.differs.len(),
            self.differs.join("\n"),
            self.faults.len(),
            self.faults.join("\n"),
            self.extras.len(),
            self.extras.join("\n")
        );
    }
}

/// Cells whose answer is printed and not asserted: B's addition beside or
/// after the row, for a vote (with CC); row 11's vote, which the Kernel reads
/// in the counted row's own past (it counts where that past shows one list);
/// and row 11's withdrawal of one's own post: the Kernel answers it with
/// `seat::withdrawal_by_author`, which persist does not read yet.
fn not_asserted(id: &str, act: Act) -> bool {
    matches!(
        (id, act),
        ("9a" | "10", Act::Vote) | ("11", Act::Vote | Act::Withdraw)
    )
}

/// Put a cell's rows into `store` in `order` and read its answer.
async fn cell_got(cell: &Cell, order: &str, store: &Engine) -> Got {
    let n = cell.rows.len();
    let seq: Vec<usize> = match order {
        "in order" => (0..n).collect(),
        "reverse" => (0..n).rev().collect(),
        _ => {
            // causal order, B's second record last
            let mut v: Vec<usize> = (0..n).filter(|i| Some(*i) != cell.late_idx).collect();
            v.extend(cell.late_idx);
            v
        }
    };
    let outcomes = put_rows(store, &cell.rows, &seq).await;
    let refused: Vec<String> = outcomes
        .iter()
        .filter(|(_, _, ok)| !ok)
        .map(|(i, w, _)| {
            format!(
                "{} {i}: {w}",
                if cell.act_idx.contains(i) {
                    "act row"
                } else {
                    "SETUP row"
                }
            )
        })
        .collect();
    let mut g = read(store, &cell.read).await;
    if !refused.is_empty() {
        g.text = format!("{}; not kept: {}", g.text, refused.join(", "));
    }
    g
}

async fn run(dsns: [&str; 3], backend: &'static str, acts: &[Act]) -> Report {
    let in_order = person_at(dsns[0], "node").await.engine;
    let reversed = person_at(dsns[1], "node").await.engine;
    let late = person_at(dsns[2], "node").await.engine;
    let mut differs: Vec<String> = Vec::new();
    let mut faults: Vec<String> = Vec::new();
    let mut extras: Vec<String> = Vec::new();
    let mut untestable: Vec<String> = Vec::new();
    // (row, act, order) -> the answer, for the rows that compare two cells
    let mut got_of: BTreeMap<(String, &'static str, &'static str), Got> = BTreeMap::new();
    let mut cells = 0usize;
    for &act in acts {
        let mut plan_ids: Vec<(&str, &str, &str, &str, Option<Class>)> = TABLE
            .iter()
            .map(|(a, b, c, d, e)| {
                // a vote is judged at the past of the row it is on, so a
                // vote beside a removal stands (the Constitution's ruling)
                if act == Act::Vote && matches!(*a, "8b" | "9c") {
                    (
                        *a,
                        *b,
                        *c,
                        "stands: a vote is judged at the past of its own row",
                        Some(Class::Effect),
                    )
                } else if act == Act::Accept && matches!(*a, "8b" | "9c") {
                    // page R3a: a seat it accepted stands whether or not
                    // the removal names it
                    (
                        *a,
                        *b,
                        *c,
                        "stands: a seat it accepted stands (R3a)",
                        Some(Class::Effect),
                    )
                } else {
                    (*a, *b, *c, *d, Some(*e))
                }
            })
            .collect();
        plan_ids.push((
            "x1",
            "row 3, and B also has a record of its own (apart from the table)",
            "B",
            "nobody's: B's own record founds a list of its own, so B is on two lists (CC ruling, as row 11)",
            None,
        ));
        plan_ids.push((
            "x2",
            "row 3, and B has two records, both issued by the person (apart from the table)",
            "B",
            "exactly like row 3 (one record)",
            None,
        ));
        for (id, list, signs, words, exp) in plan_ids {
            // A debugging aid: `PERSONS_ONLY=4:vote` runs one cell.
            if let Ok(only) = std::env::var("PERSONS_ONLY") {
                if !only.split(',').any(|o| o == format!("{id}:{}", act.name())) {
                    continue;
                }
            }
            if let Some(why) = not_testable(id, act) {
                untestable.push(format!("row {id} / {}: {why}", act.name()));
                continue;
            }
            // Row 14 is read against its control: the control runs first.
            let mut ids: Vec<String> = Vec::new();
            if id == "14" {
                ids.push("14c".to_owned());
            }
            ids.push(id.to_owned());
            if act == Act::Vote {
                ids.push(format!("{id}-0"));
                // No effect is an answer only where a vote that counts, in
                // the same place, has one.
                if matches!(exp, Some(Class::NoEffect | Class::Waiting)) {
                    ids.push(format!("{id}+1"));
                }
            }
            for cell_id in ids.iter().map(String::as_str) {
                let built = build(cell_id, act).await;
                let mut orders = vec![("in order", &in_order), ("reverse", &reversed)];
                if cell_id == "x2" {
                    orders.push(("second record last", &late));
                }
                for (order, store) in orders {
                    let tag = format!("row {cell_id} / {} [{backend}, {order}]", act.name());
                    let got = match &built {
                        Err(Fail::Setup(s)) => {
                            let line = format!("{tag}: COULD NOT BUILD: {s}");
                            println!("{line}");
                            faults.push(line);
                            continue;
                        }
                        Err(Fail::Refused(s)) => Got {
                            class: Some(Class::NoEffect),
                            text: format!("refused at draft: {s}"),
                        },
                        Ok(cell) => cell_got(cell, order, store).await,
                    };
                    got_of.insert((cell_id.to_owned(), act.name(), order), got.clone());
                    if cell_id == "14c" {
                        println!("{tag}: control, got {}", got.text);
                        continue;
                    }
                    let control = match Votes::of(cell_id).1 {
                        Votes::Tested => None,
                        Votes::Without => Some(("without the tested vote", Class::NoEffect)),
                        Votes::Other => Some(("with F2's vote for the tested one", Class::Effect)),
                    };
                    if let Some((what, must)) = control {
                        println!("{tag}: control {what}, got {}", got.text);
                        if got.class != Some(must) || got.text.contains("not kept") {
                            faults.push(format!(
                                "{tag}: this scene measures nothing: {what} it must read {must:?} and reads {:?} ({})",
                                got.class, got.text
                            ));
                        }
                        continue;
                    }
                    let is_extra = cell_id.starts_with('x');
                    if !is_extra {
                        cells += 1;
                    }
                    let (ok, expected) = if cell_id == "x1" {
                        (
                            got.class == Some(Class::NoEffect),
                            format!("{words} ({:?})", Some(Class::NoEffect)),
                        )
                    } else if cell_id == "14" || is_extra {
                        let of = if is_extra { "3" } else { "14c" };
                        // the extras are read against row 3 of the same order
                        let key_order = if order == "second record last" {
                            "in order"
                        } else {
                            order
                        };
                        let ctl = got_of.get(&(of.to_owned(), act.name(), key_order)).cloned();
                        let expected_text = format!(
                            "{words} (as {}, {})",
                            if is_extra {
                                "row 3 of this order"
                            } else {
                                "the control of one key"
                            },
                            ctl.as_ref()
                                .map_or("unknown".to_owned(), |g| format!("{:?}", g.class))
                        );
                        (
                            ctl.as_ref().map(|g| g.class) == Some(got.class),
                            expected_text,
                        )
                    } else {
                        (got.class == exp, format!("{words} ({exp:?})"))
                    };
                    let line = format!(
                        "{tag}: list [{list}], signs [{signs}]: expected {expected}, got {} ({:?}){}",
                        got.text,
                        got.class,
                        if ok { "" } else { "  <-- DIFFERS" }
                    );
                    println!("{line}");
                    if is_extra {
                        if !ok {
                            extras.push(line);
                        }
                    } else if got.text.contains("SETUP row") {
                        faults.push(line);
                    } else if !ok && not_asserted(cell_id, act) {
                        println!("  (printed, not asserted: awaiting the Kernel's release)");
                    } else if !ok {
                        differs.push(line);
                    }
                }
            }
        }
    }
    println!(
        "--- {backend}: {cells} cells read, {} differ, {} setup faults, {} extra rows differ",
        differs.len(),
        faults.len(),
        extras.len()
    );
    println!("--- not testable yet ({backend}):");
    for u in &untestable {
        println!("  {u}");
    }
    println!("  the lone-founder vote (the removed key decides alone, the row follows the removal like a grant): not built in this file yet, printed only when it is");
    println!("  rows 11b, 12a, 14a and the not-settled cases S1 to S7 of section 8: not built in this file yet");
    println!("  the whole stories (section 7, second table) need the window rows (the request, the waiting row, the landing) and the private-room device lists; not built in this file yet");
    Report {
        backend,
        cells,
        differs,
        faults,
        extras,
    }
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

/// The table, one act at a time on each backend: a test apiece, so a slow
/// runner reads the acts side by side and none nears its time bound.
macro_rules! table {
    ($sqlite:ident, $postgres:ident, $act:expr) => {
        #[test]
        fn $sqlite() {
            big(|| async {
                run(["sqlite::memory:"; 3], "sqlite", &[$act])
                    .await
                    .assert();
            });
        }

        #[cfg(feature = "postgres")]
        #[test]
        fn $postgres() {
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
                let report = run(
                    [dbs[0].0.as_str(), dbs[1].0.as_str(), dbs[2].0.as_str()],
                    "postgres",
                    &[$act],
                )
                .await;
                for (_, base, name) in dbs {
                    fresh_pg::drop_pg(&base, &name).await;
                }
                report.assert();
            });
        }
    };
}

table!(
    sqlite_persons_and_devices_accept,
    postgres_persons_and_devices_accept,
    Act::Accept
);
table!(
    sqlite_persons_and_devices_vote,
    postgres_persons_and_devices_vote,
    Act::Vote
);
table!(
    sqlite_persons_and_devices_withdraw,
    postgres_persons_and_devices_withdraw,
    Act::Withdraw
);
