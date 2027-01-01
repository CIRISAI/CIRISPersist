//! v62.8.0 (CIRISPersist#1331, CIRISKernel#121; CC 2.7.7 rules 2 and 6) --
//! one invitation, two opposite replies by the invitee (from one device or
//! two): what persist admits, what the signer's duty refuses, how a proposal
//! reads, and when an invitation is still owed its seal. Both backends;
//! postgres runs on a database of its own when `CIRIS_PERSIST_TEST_PG_URL`
//! is set.
//!
//! The ruling this witnesses:
//! - both replies are ADMITTED, in either order; a widening that cites the
//!   acceptance seats while no decline is in its past; a decline held later
//!   re-judges nothing (the Kernel's part, CIRISKernel#121);
//! - the member's node does not DRAFT or COSIGN a widening while it holds an
//!   unwithdrawn decline, or both replies (`membership_declined` /
//!   `membership_reply_conflict`); a reply withdrawn by its own signer stops
//!   counting;
//! - `Engine::proposal_reading` says open, accepted, declined, contested,
//!   withdrawn or expired;
//! - `owed_by` owes a seal for a proposal until the INVITEE answers it.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::moderation::{roster_vote, VoteState};
use ciris_persist::ask::produce::{
    accept_invitation, content_withdraw, counted_widening, decline_invitation, found_room,
    further_voice, key_record, occurrence, propose_member, revoke_key, BindingScope, Change,
    Founder, Founding, GrantPlacement, GroupKind, KeyRecord, KeyRevocation, Occurrence,
    OccurrenceKind, Pen, Proposal, Retraction, RoomKeyFacts, RoomVoice,
};
use ciris_persist::ask::produce::{evict_device, Eviction};
use ciris_persist::ask::replies::{ProposalState, WideningError};
use ciris_persist::ask::seats::{group_id32, room_member, Member};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use sha2::Digest as _;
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

async fn person(dsn: &str, ty: &str) -> Person {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "reply").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("reply-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("reply".into()),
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

async fn room_key(p: &Person, group: &str, person: &str, nonce: u8, at: u64) -> (Vec<u8>, RowId) {
    let commitment =
        ciris_verify_core::edition2::room::seat_commitment(group, &p.pen.kid, person, &[nonce; 32])
            .expect("commitment");
    let xw = vec![0x42u8; 1216];
    let rec = key_record(&KeyRecord {
        key: &p.key,
        identity_types: &["user"],
        asserted_at_ms: at,
        valid_until_ms: None,
        evidence: None,
        room: Some(RoomKeyFacts {
            room: group,
            kind: GroupKind::Community,
            kem_xwing_pubkey: &xw,
            seat_commitment: &commitment,
            voice: None,
        }),
        issuer: None,
    })
    .expect("room key record");
    let st = p.engine.sign_draft(&rec).await.expect("sign");
    let id = RowId::of_statement(&st).unwrap();
    (st, id)
}

/// The one clock of this file: a fixed one, installed once, so expiry reads
/// the same instant on every run and no test depends on the wall.
fn now_ms() -> u64 {
    static CLOCK: std::sync::Once = std::sync::Once::new();
    CLOCK.call_once(|| {
        let at = chrono::DateTime::from_timestamp_millis(1_800_000_000_000).unwrap();
        ciris_persist::host::clock::install(Arc::new(ciris_persist::host::FixedClock::new(at)));
    });
    u64::try_from(ciris_persist::host::clock::now().timestamp_millis()).unwrap()
}

/// Failures collected, so one run names every disagreement.
#[derive(Default)]
struct Fails(Vec<String>);
impl Fails {
    fn check(&mut self, ok: bool, what: impl FnOnce() -> String) {
        if !ok {
            self.0.push(what());
        }
    }
    fn done(self, case: &str) {
        assert!(self.0.is_empty(), "{case}: {}", self.0.join("\n  "));
    }
}

/// One invitation of `rb` (two devices: `rb`'s own key and `d`) by `ra`.
struct World {
    store: Engine,
    ra: Person,
    rb: Person,
    d: Person,
    dev_pen: Pen,
    group: String,
    founding: RowId,
    head_a: RowId,
    head_b: RowId,
    base: u64,
    prop_st: Vec<u8>,
    prop_row: RowId,
    /// The row of the device's own addition to the self roster.
    occ_row: RowId,
    stranger: Person,
    /// Statements held so far (setup rows are held by `world`).
    _fresh: (),
}

/// `expires_in_ms`: the proposal's lifetime after `base`. Setup rows are held;
/// the proposal and the replies are not.
async fn world(dsn: &str, expires_at_ms: Option<u64>) -> World {
    world_with(dsn, expires_at_ms, 1_050).await
}

/// `device_at`: when the invitee's second device joins (its record is 50 ms
/// earlier); the proposal is signed at 1_200.
async fn world_with(dsn: &str, expires_at_ms: Option<u64>, device_at: u64) -> World {
    let base = now_ms() - 86_400_000;
    let mem = "sqlite::memory:";
    let ra = person(dsn, "user").await;
    let rb = person(mem, "user").await;
    let pa = person(mem, "user").await;
    let pb = person(mem, "user").await;
    let d = person(mem, "user").await;
    let stranger = person(mem, "user").await;
    let store = ra.engine.clone();
    let nonce: [u8; 32] = sha2::Sha256::digest(fresh()).into();
    let group = ciris_persist::federation::edition2::group_id::derive_group_id(
        "community",
        &[ra.pen.iss.as_str()],
        base + 1000,
        &nonce,
    );
    let (rec_a, head_a) = room_key(&ra, &group, &pa.pen.iss, 5, base + 900).await;
    let (rec_b, head_b) = room_key(&rb, &group, &pb.pen.iss, 6, base + 900).await;
    let founders = [Founder {
        key: ra.pen.iss.clone(),
        role: Some("founder".into()),
    }];
    let holders: [&str; 1] = [ra.pen.iss.as_str()];
    let duties: [(&str, &[&str]); 1] = [("moderate", &holders)];
    let f = found_room(
        &ra.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "chat",
            founders: &founders,
            duty_holders: &duties,
            consensus_protocol: "majority",
            founded_at_ms: base + 1000,
            nonce: &nonce,
            membership: Some("private"),
            cites: &[head_a.0],
            voice: Some(&head_a.0),
        },
    )
    .expect("found_room");
    let fst = ra.engine.sign_draft(&f.draft).await.expect("sign");
    let founding = RowId::of_statement(&fst).unwrap();
    let prop = propose_member(
        &ra.pen,
        &rb.pen.iss,
        &Proposal {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Community,
            group: &group,
            head: &founding.0,
            role: None,
            asserted_at_ms: base + 1_200,
            expires_at_ms: expires_at_ms.unwrap_or(base + 86_400_000 * 10),
            voice: RoomVoice::Private(&head_a.0),
        },
    )
    .expect("proposal");
    let prop_st = ra.engine.sign_draft(&prop).await.expect("sign");
    let prop_row = RowId::of_statement(&prop_st).unwrap();

    // The invitee's second device: its record is issued by the invitee, a
    // live self occurrence holds a room-binding key (so `owed_by` sees it).
    let dev_rec = key_record(&KeyRecord {
        key: &d.key,
        identity_types: &["user"],
        asserted_at_ms: base + device_at - 50,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&rb.pen.iss),
    })
    .expect("device record");
    let dev_rec_st = d.engine.sign_draft(&dev_rec).await.expect("sign");
    let dev_rec_row = RowId::of_statement(&dev_rec_st).unwrap();
    let xw = vec![0x42u8; 1216];
    let occ = occurrence(
        &rb.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &rb.pen.iss,
            occurrence_key_id: &d.pen.iss,
            device_class: "phone",
            asserted_at_ms: base + device_at,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head_b.0,
            further_heads: &[],
            cites: &[dev_rec_row.0],
            room_binding_xwing_pubkey: Some(&xw),
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("occurrence");
    let occ_a = rb.engine.sign_draft(&occ).await.expect("sign");
    let occ_row = RowId::of_statement(&occ_a).unwrap();
    let occ_b = d
        .engine
        .sign_draft(&further_voice(&occ_a, &d.pen).expect("voice"))
        .await
        .expect("sign");
    for st in [
        &pa.record,
        &pb.record,
        &stranger.record,
        &rec_a,
        &rec_b,
        &fst,
        &dev_rec_st,
        &occ_a,
        &occ_b,
    ] {
        store.put_edition2_statement(st, None).await.expect("setup");
    }
    let dev_pen = Pen {
        kid: d.pen.kid,
        iss: rb.pen.iss.clone(),
    };
    World {
        store,
        ra,
        rb,
        d,
        dev_pen,
        group,
        founding,
        head_a,
        head_b,
        base,
        prop_st,
        prop_row,
        occ_row,
        stranger,
        _fresh: (),
    }
}

/// A signed reply: the acceptance (by `rb`) or the decline (by `rb`, or by the
/// device `d` under the invitee's identity).
struct Reply {
    st: Vec<u8>,
    row: RowId,
}

impl World {
    async fn acceptance(&self, at: u64) -> Reply {
        self.acceptance_by(at, false).await
    }

    async fn acceptance_by(&self, at: u64, by_device: bool) -> Reply {
        let (pen, who) = if by_device {
            (&self.dev_pen, &self.d)
        } else {
            (&self.rb.pen, &self.rb)
        };
        let acc = accept_invitation(
            pen,
            GroupKind::Community,
            &self.group,
            &self.prop_row.0,
            None,
            &RoomVoice::Private(&self.head_b.0),
            &[],
            self.base + at,
        )
        .expect("acceptance");
        let st = who.engine.sign_draft(&acc).await.expect("sign");
        let row = RowId::of_statement(&st).unwrap();
        Reply { st, row }
    }

    async fn decline(&self, at: u64, by_device: bool) -> Reply {
        let (pen, who) = if by_device {
            (&self.dev_pen, &self.d)
        } else {
            (&self.rb.pen, &self.rb)
        };
        let dec = decline_invitation(
            pen,
            GroupKind::Community,
            &self.group,
            &self.prop_row.0,
            &RoomVoice::Private(&self.head_b.0),
            self.base + at,
        )
        .expect("decline");
        let st = who.engine.sign_draft(&dec).await.expect("sign");
        let row = RowId::of_statement(&st).unwrap();
        Reply { st, row }
    }

    /// The counted widening citing `acc`, signed by the room's founder.
    async fn widening(&self, acc: &Reply) -> (Vec<u8>, RowId) {
        let wid = counted_widening(
            &self.ra.pen,
            &self.change(),
            &acc.row.0,
            None,
            self.base + 1_400,
        )
        .expect("widening");
        let st = self.ra.engine.sign_draft(&wid).await.expect("sign");
        let row = RowId::of_statement(&st).unwrap();
        (st, row)
    }

    fn change(&self) -> Change<'_> {
        Change {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Community,
            group: &self.group,
            member: &self.rb.pen.iss,
            head: &self.founding.0,
            further_heads: &[],
            effective_at_ms: self.base + 1_400,
            asserted_at_ms: self.base + 1_400,
            voice: RoomVoice::Private(&self.head_a.0),
        }
    }

    /// `signer` takes its own reply back (a `withdraws` naming it).
    async fn withdraw(
        &self,
        pen: &Pen,
        who: &Person,
        target: &[u8],
        head_voice: &RowId,
        at: u64,
    ) -> Vec<u8> {
        let d = content_withdraw(
            pen,
            &Retraction {
                target_statement: target,
                head: &self.founding.0,
                voice: RoomVoice::Private(&head_voice.0),
                asserted_at_ms: self.base + at,
            },
        )
        .expect("withdraw draft");
        who.engine.sign_draft(&d).await.expect("sign")
    }

    /// Whether `row` is held under the proposal's `answers`.
    async fn answers_hold(&self, row: &RowId) -> bool {
        let dir = self.store.federation_directory();
        ciris_persist::ask::rows::rows_naming_role(dir.as_ref(), &self.prop_row, "answers")
            .await
            .expect("answers")
            .contains(row)
    }

    /// The device `d` revokes itself after `after`, keeping `held` good.
    async fn revoke_device(&self, after: u64, held: Option<&RowId>) -> bool {
        let rev = revoke_key(
            &self.d.pen,
            &KeyRevocation {
                revoked_key: &self.d.pen.iss,
                revoked_after_ms: Some(self.base + after),
                placement: GrantPlacement::SelfScope,
                cites: &[],
                trusted_through: &held.map(|h| h.0).into_iter().collect::<Vec<_>>(),
                asserted_at_ms: self.base + after + 1,
            },
        )
        .expect("revocation");
        let st = self.d.engine.sign_draft(&rev).await.expect("sign");
        self.put(&st).await
    }

    async fn put(&self, st: &[u8]) -> bool {
        self.store.put_edition2_statement(st, None).await.is_ok()
    }

    async fn state(&self) -> ProposalState {
        self.store
            .proposal_reading(&self.prop_row)
            .await
            .expect("reading")
            .state
    }

    async fn member(&self) -> bool {
        let dir = self.store.federation_directory();
        let gid = group_id32(&self.group).expect("group id");
        let thumb = ciris_verify_core::edition2::thumbprint(&self.rb.key);
        matches!(
            room_member(
                dir.as_ref(),
                &gid,
                thumb,
                ciris_persist::ask::seats::Reader::Everyone
            )
            .await,
            Ok(Member::Member { .. })
        )
    }

    async fn seals(&self) -> usize {
        let o = self
            .store
            .owed_by(
                &self.ra.pen.iss,
                std::slice::from_ref(&self.ra.pen.iss),
                &[],
            )
            .await
            .expect("owed_by");
        assert!(o.waiting.is_empty(), "owed_by waits on {:?}", o.waiting);
        o.owed
            .iter()
            .filter(|x| format!("{:?}", x.act).contains("InvitationSeal"))
            .count()
    }
}

/// Which refusal a duty returned.
fn rule<T>(r: &Result<T, WideningError>) -> Option<&'static str> {
    match r {
        Err(WideningError::Refused { rule, .. }) => Some(rule),
        _ => None,
    }
}

// ---- 1. what is correct today and does not change ---------------------------

/// Both replies are admitted in either order, one device or two, whichever is
/// signed earlier; a widening citing the acceptance seats; a decline held
/// AFTER the widening re-judges nothing.
async fn both_admitted_and_widening_seats(dsn: &str, _b: &str) {
    let mut f = Fails::default();
    for by_device in [false, true] {
        // (plan, acc_at, dec_at)
        for (plan, acc_at, dec_at) in [
            (["acc", "dec", "wid"], 1_300, 1_350),
            (["dec", "acc", "wid"], 1_300, 1_350),
            (["acc", "dec", "wid"], 1_350, 1_300),
            (["acc", "wid", "dec"], 1_300, 1_350),
        ] {
            let w = world(dsn, None).await;
            assert!(w.put(&w.prop_st).await);
            let acc = w.acceptance(acc_at).await;
            let dec = w.decline(dec_at, by_device).await;
            let (wid, _) = w.widening(&acc).await;
            let case = format!("device={by_device} {plan:?} acc={acc_at} dec={dec_at}");
            for step in plan {
                let (st, name) = match step {
                    "acc" => (&acc.st, "acceptance"),
                    "dec" => (&dec.st, "decline"),
                    _ => (&wid, "widening"),
                };
                let ok = w.put(st).await;
                f.check(ok, || format!("{case}: the door refused the {name}"));
            }
            f.check(w.member().await, || {
                format!("{case}: the widening citing the acceptance did not seat")
            });
        }
        // A widening held BEFORE the decline stays seated after it.
        let w = world(dsn, None).await;
        w.put(&w.prop_st).await;
        let acc = w.acceptance(1_300).await;
        let dec = w.decline(1_350, by_device).await;
        let (wid, _) = w.widening(&acc).await;
        w.put(&acc.st).await;
        w.put(&wid).await;
        f.check(w.member().await, || "accept+widen: not seated".into());
        w.put(&dec.st).await;
        f.check(w.member().await, || {
            format!("device={by_device}: a decline held later unseated (it re-judges nothing)")
        });
    }
    f.done("both replies admitted; widening seats");
}

// ---- 2. the signer's duty -----------------------------------------------------

async fn duty_refuses_draft_and_cosign(dsn: &str, _b: &str) {
    let mut f = Fails::default();
    for by_device in [false, true] {
        let tag = format!("device={by_device}");
        // a. acceptance only: the duty is clear.
        let w = world(dsn, None).await;
        w.put(&w.prop_st).await;
        let acc = w.acceptance(1_300).await;
        w.put(&acc.st).await;
        let (wid, _) = w.widening(&acc).await;
        let d = w
            .store
            .widening_draft(&w.ra.pen, &w.change(), &acc.row, None, w.base + 1_400)
            .await;
        f.check(d.is_ok(), || format!("{tag} a: draft refused: {d:?}"));
        let c = w.store.widening_cosign(&w.ra.pen, &wid).await;
        f.check(c.is_ok(), || format!("{tag} a: cosign refused: {c:?}"));

        // b. both replies held: contested, both refused.
        let dec = w.decline(1_350, by_device).await;
        w.put(&dec.st).await;
        let d = w
            .store
            .widening_draft(&w.ra.pen, &w.change(), &acc.row, None, w.base + 1_400)
            .await;
        f.check(rule(&d) == Some("membership_reply_conflict"), || {
            format!("{tag} b: draft over both replies: {d:?}")
        });
        let c = w.store.widening_cosign(&w.ra.pen, &wid).await;
        f.check(rule(&c) == Some("membership_reply_conflict"), || {
            format!("{tag} b: cosign over both replies: {c:?}")
        });

        // c. the decline withdrawn by its signer: the acceptance counts.
        let pen = if by_device { &w.dev_pen } else { &w.rb.pen };
        let who = if by_device { &w.d } else { &w.rb };
        let wd = w.withdraw(pen, who, &dec.st, &w.head_b, 1_360).await;
        let kept = w.put(&wd).await;
        f.check(kept, || {
            format!("{tag} c: the door refused the decline's withdrawal")
        });
        let d = w
            .store
            .widening_draft(&w.ra.pen, &w.change(), &acc.row, None, w.base + 1_400)
            .await;
        f.check(d.is_ok(), || {
            format!("{tag} c: decline withdrawn, draft: {d:?}")
        });
        let c = w.store.widening_cosign(&w.ra.pen, &wid).await;
        f.check(c.is_ok(), || {
            format!("{tag} c: decline withdrawn, cosign: {c:?}")
        });

        // d. the acceptance withdrawn instead: the decline stands.
        let w = world(dsn, None).await;
        w.put(&w.prop_st).await;
        let acc = w.acceptance(1_300).await;
        let dec = w.decline(1_350, by_device).await;
        let (wid, _) = w.widening(&acc).await;
        w.put(&acc.st).await;
        w.put(&dec.st).await;
        let wa = w
            .withdraw(&w.rb.pen, &w.rb, &acc.st, &w.head_b, 1_360)
            .await;
        let kept = w.put(&wa).await;
        f.check(kept, || {
            format!("{tag} d: the door refused the acceptance's withdrawal")
        });
        let d = w
            .store
            .widening_draft(&w.ra.pen, &w.change(), &acc.row, None, w.base + 1_400)
            .await;
        f.check(rule(&d) == Some("membership_declined"), || {
            format!("{tag} d: acceptance withdrawn, draft: {d:?}")
        });
        let c = w.store.widening_cosign(&w.ra.pen, &wid).await;
        f.check(rule(&c) == Some("membership_declined"), || {
            format!("{tag} d: acceptance withdrawn, cosign: {c:?}")
        });
    }
    // e. a statement that is no widening is no cosign.
    let w = world(dsn, None).await;
    let c = w.store.widening_cosign(&w.ra.pen, &w.prop_st).await;
    f.check(matches!(c, Err(WideningError::NotAWidening(_))), || {
        format!("e: cosign of a proposal: {c:?}")
    });
    // f. an acceptance this node does not hold, and no decline: wait.
    let acc = w.acceptance(1_300).await;
    let d = w
        .store
        .widening_draft(&w.ra.pen, &w.change(), &acc.row, None, w.base + 1_400)
        .await;
    f.check(matches!(d, Err(WideningError::Waiting { .. })), || {
        format!("f: unheld acceptance: {d:?}")
    });
    // g. an acceptance NOT held, a decline by the invitee held: the node
    // cannot read which proposal the cited acceptance answers, so it WAITS on
    // that row (draft, cosign, `voice_held_row`); once the acceptance lands
    // it names the proposal, and the duty refuses (both replies held).
    for by_device in [false, true] {
        let tag = format!("device={by_device}");
        let w = world(dsn, None).await;
        w.put(&w.prop_st).await;
        let acc = w.acceptance(1_300).await;
        let dec = w.decline(1_350, by_device).await;
        let (wid, wid_row) = w.widening(&acc).await;
        w.put(&dec.st).await;
        let d = w
            .store
            .widening_draft(&w.ra.pen, &w.change(), &acc.row, None, w.base + 1_400)
            .await;
        f.check(matches!(d, Err(WideningError::Waiting { .. })), || {
            format!("{tag} g: decline held, acceptance unheld, draft: {d:?}")
        });
        let c = w.store.widening_cosign(&w.ra.pen, &wid).await;
        f.check(matches!(c, Err(WideningError::Waiting { .. })), || {
            format!("{tag} g: decline held, acceptance unheld, cosign: {c:?}")
        });
        w.put(&wid).await;
        let v = w.store.voice_held_row(&wid_row.hex(), None).await;
        f.check(
            v.as_ref()
                .err()
                .is_some_and(|e| format!("{e:?}").contains("waiting on")),
            || format!("{tag} g: voice_held_row, acceptance unheld: {v:?}"),
        );
        // the acceptance lands: both replies are held, the duty refuses.
        w.put(&acc.st).await;
        let d = w
            .store
            .widening_draft(&w.ra.pen, &w.change(), &acc.row, None, w.base + 1_400)
            .await;
        f.check(rule(&d) == Some("membership_reply_conflict"), || {
            format!("{tag} g: acceptance landed, draft: {d:?}")
        });
        let v = w.store.voice_held_row(&wid_row.hex(), None).await;
        f.check(
            v.as_ref()
                .err()
                .is_some_and(|e| format!("{e:?}").contains("membership_reply_conflict")),
            || format!("{tag} g: acceptance landed, voice_held_row: {v:?}"),
        );
    }
    // h. `voice_held_row` voices a widening over an accepted proposal.
    let w = world(dsn, None).await;
    w.put(&w.prop_st).await;
    let acc = w.acceptance(1_300).await;
    w.put(&acc.st).await;
    let (wid, wid_row) = w.widening(&acc).await;
    w.put(&wid).await;
    let v = w.store.voice_held_row(&wid_row.hex(), None).await;
    f.check(v.is_ok(), || format!("h: voice_held_row, accepted: {v:?}"));
    // i. and refuses it once the decline is held too.
    let dec = w.decline(1_350, false).await;
    w.put(&dec.st).await;
    let v = w.store.voice_held_row(&wid_row.hex(), None).await;
    f.check(
        v.as_ref()
            .err()
            .is_some_and(|e| format!("{e:?}").contains("membership_reply_conflict")),
        || format!("i: voice_held_row, contested: {v:?}"),
    );
    f.done("the signer's duty");
}

// ---- 2b. Kernel 0.6.24 (CIRISKernel#121; CC 3.1.3.2) ------------------------------

/// A widening that names an acceptance its key withdrew, no decline standing,
/// is `membership_acceptance_withdrawn` (terminal); a proposal whose every
/// reply by the invitee is withdrawn is unanswered again, and the invitee may
/// answer it again.
async fn a_withdrawn_acceptance_is_terminal_and_the_invitee_may_answer_again(dsn: &str, _b: &str) {
    let mut f = Fails::default();
    let w = world(dsn, None).await;
    w.put(&w.prop_st).await;
    let acc = w.acceptance(1_300).await;
    let (wid, _) = w.widening(&acc).await;
    w.put(&acc.st).await;
    let wa = w
        .withdraw(&w.rb.pen, &w.rb, &acc.st, &w.head_b, 1_360)
        .await;
    f.check(w.put(&wa).await, || {
        "the acceptance's withdrawal is refused".into()
    });
    let d = w
        .store
        .widening_draft(&w.ra.pen, &w.change(), &acc.row, None, w.base + 1_400)
        .await;
    f.check(rule(&d) == Some("membership_acceptance_withdrawn"), || {
        format!("draft over a withdrawn acceptance: {d:?}")
    });
    let c = w.store.widening_cosign(&w.ra.pen, &wid).await;
    f.check(rule(&c) == Some("membership_acceptance_withdrawn"), || {
        format!("cosign over a withdrawn acceptance: {c:?}")
    });
    // every reply withdrawn: unanswered again
    let st = w.state().await;
    f.check(st == ProposalState::Open, || {
        format!("every reply withdrawn reads {st:?}, wanted Open")
    });
    // the invitee answers again: accepted, and a widening on the new
    // acceptance is no refusal
    let again = w.acceptance(1_500).await;
    w.put(&again.st).await;
    let st = w.state().await;
    f.check(st == ProposalState::Accepted, || {
        format!("answered again reads {st:?}, wanted Accepted")
    });
    let d = w
        .store
        .widening_draft(&w.ra.pen, &w.change(), &again.row, None, w.base + 1_600)
        .await;
    f.check(d.is_ok(), || format!("draft on the new acceptance: {d:?}"));
    f.done("a withdrawn acceptance");
}

// ---- 3. the read ----------------------------------------------------------------

async fn proposal_reads_five_answers(dsn: &str, _b: &str) {
    let mut f = Fails::default();
    let mut expect = |got: ProposalState, want: ProposalState, what: &str| {
        f.check(got == want, || format!("{what}: {got:?}, wanted {want:?}"));
    };
    // open
    let w = world(dsn, None).await;
    w.put(&w.prop_st).await;
    expect(w.state().await, ProposalState::Open, "proposal only");
    // accepted
    let acc = w.acceptance(1_300).await;
    w.put(&acc.st).await;
    expect(w.state().await, ProposalState::Accepted, "acceptance");
    // contested
    let dec = w.decline(1_350, false).await;
    w.put(&dec.st).await;
    expect(w.state().await, ProposalState::Contested, "both replies");
    // acceptance withdrawn: the decline stands, the proposal is ended
    let wa = w
        .withdraw(&w.rb.pen, &w.rb, &acc.st, &w.head_b, 1_360)
        .await;
    w.put(&wa).await;
    expect(
        w.state().await,
        ProposalState::Declined,
        "acceptance withdrawn",
    );
    // declined, no acceptance at all
    let w = world(dsn, None).await;
    w.put(&w.prop_st).await;
    let dec = w.decline(1_350, true).await;
    w.put(&dec.st).await;
    expect(
        w.state().await,
        ProposalState::Declined,
        "decline only (device)",
    );
    // decline withdrawn: open again
    let wd = w
        .withdraw(&w.dev_pen, &w.d, &dec.st, &w.head_b, 1_360)
        .await;
    w.put(&wd).await;
    expect(w.state().await, ProposalState::Open, "decline withdrawn");
    // withdrawn by the proposer
    let w = world(dsn, None).await;
    w.put(&w.prop_st).await;
    let wp = w
        .withdraw(&w.ra.pen, &w.ra, &w.prop_st, &w.head_a, 1_250)
        .await;
    w.put(&wp).await;
    expect(
        w.state().await,
        ProposalState::Withdrawn,
        "proposal withdrawn",
    );
    // expired
    let w = world(dsn, Some(now_ms() - 86_400_000 + 1_250)).await;
    w.put(&w.prop_st).await;
    expect(w.state().await, ProposalState::Expired, "past expires_at");
    // a reply of a stranger names the proposal and is no answer
    let w = world(dsn, None).await;
    w.put(&w.prop_st).await;
    let strange = decline_invitation(
        &w.stranger.pen,
        GroupKind::Community,
        &w.group,
        &w.prop_row.0,
        &RoomVoice::Private(&w.head_b.0),
        w.base + 1_350,
    )
    .expect("decline");
    let st = w.stranger.engine.sign_draft(&strange).await.expect("sign");
    let srow = RowId::of_statement(&st).unwrap();
    let held = w.put(&st).await && w.answers_hold(&srow).await;
    // (the negative proves nothing unless the row is held under `answers`)
    expect(
        if held {
            w.state().await
        } else {
            ProposalState::Contested
        },
        ProposalState::Open,
        "a stranger's decline (held)",
    );
    f.done("the proposal reading");
}

// ---- 4. the seal ------------------------------------------------------------------

async fn seal_is_owed_until_the_invitee_answers(dsn: &str, _b: &str) {
    let mut f = Fails::default();
    let w = world(dsn, None).await;
    w.put(&w.prop_st).await;
    let n = w.seals().await;
    f.check(n == 1, || {
        format!("open proposal: {n} seals owed, wanted 1")
    });
    // a stranger's decline naming the proposal does not answer it
    let strange = decline_invitation(
        &w.stranger.pen,
        GroupKind::Community,
        &w.group,
        &w.prop_row.0,
        &RoomVoice::Private(&w.head_b.0),
        w.base + 1_350,
    )
    .expect("decline");
    let st = w.stranger.engine.sign_draft(&strange).await.expect("sign");
    let srow = RowId::of_statement(&st).unwrap();
    let held = w.put(&st).await && w.answers_hold(&srow).await;
    f.check(held, || {
        "the stranger's decline is not held under answers".into()
    });
    let n = w.seals().await;
    f.check(n == 1, || {
        format!("a stranger's decline: {n} seals owed, wanted 1")
    });
    // the invitee's decline (from the second device) answers it
    let dec = w.decline(1_350, true).await;
    w.put(&dec.st).await;
    let n = w.seals().await;
    f.check(n == 0, || {
        format!("invitee declined: {n} seals owed, wanted 0")
    });
    // withdrawn, it is open again
    let wd = w
        .withdraw(&w.dev_pen, &w.d, &dec.st, &w.head_b, 1_360)
        .await;
    w.put(&wd).await;
    let n = w.seals().await;
    f.check(n == 1, || {
        format!("decline withdrawn: {n} seals owed, wanted 1")
    });
    // the invitee's acceptance answers it; both replies leave it answered
    let acc = w.acceptance(1_300).await;
    w.put(&acc.st).await;
    let n = w.seals().await;
    f.check(n == 0, || {
        format!("invitee accepted: {n} seals owed, wanted 0")
    });
    let dec2 = w.decline(1_370, false).await;
    w.put(&dec2.st).await;
    let n = w.seals().await;
    f.check(n == 0, || format!("both replies: {n} seals owed, wanted 0"));
    // a withdrawn proposal is owed no seal
    let w = world(dsn, None).await;
    w.put(&w.prop_st).await;
    let wp = w
        .withdraw(&w.ra.pen, &w.ra, &w.prop_st, &w.head_a, 1_250)
        .await;
    w.put(&wp).await;
    let n = w.seals().await;
    f.check(n == 0, || {
        format!("proposal withdrawn: {n} seals owed, wanted 0")
    });
    f.done("the seal");
}

// ---- 5. replies are judged AT THEIR ROW, by any proven voice ------------------

/// CC 2.7.7: "The owner's revocation leaves the key live and unowned and its
/// statements standing." A device that signed a reply and was later revoked
/// leaves the reply standing: the decline still counts, the acceptance too.
async fn replies_stand_after_the_device_is_revoked(dsn: &str, _b: &str) {
    let mut f = Fails::default();
    let w = world(dsn, None).await;
    w.put(&w.prop_st).await;
    let acc = w.acceptance(1_300).await;
    let dec = w.decline(1_350, true).await;
    w.put(&acc.st).await;
    w.put(&dec.st).await;
    f.check(w.state().await == ProposalState::Contested, || {
        "before the revocation: not contested".into()
    });
    f.check(w.revoke_device(1_351, Some(&dec.row)).await, || {
        "the door refused the device's self-revocation".into()
    });
    let s = w.state().await;
    f.check(s == ProposalState::Contested, || {
        format!("decline by a since-revoked device: {s:?}, wanted Contested")
    });
    let w = world(dsn, None).await;
    w.put(&w.prop_st).await;
    let acc = w.acceptance_by(1_300, true).await;
    w.put(&acc.st).await;
    f.check(w.revoke_device(1_301, Some(&acc.row)).await, || {
        "the door refused the device's self-revocation (acceptance)".into()
    });
    let s = w.state().await;
    f.check(s == ProposalState::Accepted, || {
        format!("acceptance by a since-revoked device: {s:?}, wanted Accepted")
    });
    f.done("replies judged at their row");
}

/// A stranger's statement over the invitee's decline payload (a further voice
/// of another key) neither hides the invitee's reply nor makes it the
/// stranger's.
async fn a_strangers_voice_does_not_hide_the_reply(dsn: &str, _b: &str) {
    let mut f = Fails::default();
    let w = world(dsn, None).await;
    w.put(&w.prop_st).await;
    let dec = w.decline(1_350, false).await;
    let sv = further_voice(&dec.st, &w.stranger.pen).expect("voice");
    let sst = w.stranger.engine.sign_draft(&sv).await.expect("sign");
    // (If the door refuses a lone foreign voice, the case cannot arise
    // there; the reading is asserted either way.)
    let foreign_held = w.put(&sst).await;
    let own_held = w.put(&dec.st).await && w.answers_hold(&dec.row).await;
    f.check(own_held, || "the invitee's decline is not held".into());
    let _ = foreign_held; // a refused lone foreign voice cannot hide anything
    let s = w.state().await;
    f.check(s == ProposalState::Declined, || {
        format!("a stranger's voice first, the invitee's second: {s:?}, wanted Declined")
    });
    f.done("a stranger's voice");
}

// ---- 6. the duty's scope ------------------------------------------------------

async fn duty_scope(dsn: &str, _b: &str) {
    let mut f = Fails::default();
    let w = world(dsn, None).await;
    w.put(&w.prop_st).await;
    let acc = w.acceptance(1_300).await;
    let dec = w.decline(1_350, false).await;
    w.put(&acc.st).await;
    w.put(&dec.st).await;
    // A widening citing no acceptance (a key record; the proposal): no
    // proposal, so the duty is Ok though the replies are contested.
    for (what, cite) in [("a key record", w.head_b), ("the proposal", w.prop_row)] {
        let wid = counted_widening(&w.ra.pen, &w.change(), &cite.0, None, w.base + 1_400)
            .expect("widening");
        let st = w.ra.engine.sign_draft(&wid).await.expect("sign");
        let c = w.store.widening_cosign(&w.ra.pen, &st).await;
        f.check(c.is_ok(), || format!("cites {what}: cosign refused: {c:?}"));
        let d = w
            .store
            .widening_draft(&w.ra.pen, &w.change(), &cite, None, w.base + 1_400)
            .await;
        f.check(d.is_ok(), || format!("cites {what}: draft refused: {d:?}"));
    }
    // A widening drafted from JSON is under the duty too.
    let env = serde_json::json!({
        "dimension": "membership:widening:v1",
        "group": w.group,
        "member": w.rb.pen.iss,
        "refs": { "also": { "cites": [acc.row.hex()] } },
    });
    let d = w
        .store
        .statement_draft(
            "scores",
            &env,
            &w.ra.pen.iss,
            &hex::encode(w.ra.pen.kid),
            &w.rb.pen.iss,
            w.base + 1_400,
            None,
        )
        .await;
    f.check(
        d.as_ref()
            .err()
            .is_some_and(|e| format!("{e:?}").contains("membership_reply_conflict")),
        || format!("statement_draft over contested replies: {d:?}"),
    );
    f.done("the duty's scope");
}

// ---- 7. precedence and withdrawals -------------------------------------------

async fn precedence_and_who_withdraws(dsn: &str, _b: &str) {
    let mut f = Fails::default();
    // accepted, then the proposal withdrawn: Withdrawn outranks Accepted
    // until a widening citing the acceptance is held.
    let w = world(dsn, None).await;
    w.put(&w.prop_st).await;
    let acc = w.acceptance(1_300).await;
    w.put(&acc.st).await;
    let wp = w
        .withdraw(&w.ra.pen, &w.ra, &w.prop_st, &w.head_a, 1_320)
        .await;
    w.put(&wp).await;
    let s = w.state().await;
    f.check(s == ProposalState::Withdrawn, || {
        format!("accepted then proposal withdrawn: {s:?}, wanted Withdrawn")
    });
    let (wid, _) = w.widening(&acc).await;
    w.put(&wid).await;
    let s = w.state().await;
    f.check(s == ProposalState::Accepted, || {
        format!("... with a widening citing the acceptance held: {s:?}, wanted Accepted")
    });
    // accepted and expired: Expired, then Accepted once widened.
    let w = world(dsn, Some(now_ms() - 86_400_000 + 1_250)).await;
    w.put(&w.prop_st).await;
    let acc = w.acceptance(1_300).await;
    w.put(&acc.st).await;
    let s = w.state().await;
    f.check(s == ProposalState::Expired, || {
        format!("accepted, expired: {s:?}, wanted Expired")
    });
    let (wid, _) = w.widening(&acc).await;
    w.put(&wid).await;
    let s = w.state().await;
    f.check(s == ProposalState::Accepted, || {
        format!("accepted, expired, widened: {s:?}, wanted Accepted")
    });
    // an acceptance alone, withdrawn: Open.
    let w = world(dsn, None).await;
    w.put(&w.prop_st).await;
    let acc = w.acceptance(1_300).await;
    w.put(&acc.st).await;
    let wa = w
        .withdraw(&w.rb.pen, &w.rb, &acc.st, &w.head_b, 1_320)
        .await;
    w.put(&wa).await;
    let s = w.state().await;
    f.check(s == ProposalState::Open, || {
        format!("acceptance alone withdrawn: {s:?}, wanted Open")
    });
    // acceptance and decline, the decline withdrawn: Accepted.
    let w = world(dsn, None).await;
    w.put(&w.prop_st).await;
    let acc = w.acceptance(1_300).await;
    let dec = w.decline(1_350, false).await;
    w.put(&acc.st).await;
    w.put(&dec.st).await;
    let wd = w
        .withdraw(&w.rb.pen, &w.rb, &dec.st, &w.head_b, 1_360)
        .await;
    w.put(&wd).await;
    let s = w.state().await;
    f.check(s == ProposalState::Accepted, || {
        format!("decline withdrawn: {s:?}, wanted Accepted")
    });
    // a THIRD PARTY's withdrawal of the invitee's decline changes nothing: a
    // stranger's key claims the invitee's identity, which no record proves;
    // whether the door keeps the row or not, the decline stands.
    let w = world(dsn, None).await;
    w.put(&w.prop_st).await;
    let dec = w.decline(1_350, false).await;
    w.put(&dec.st).await;
    let forged = Pen {
        kid: w.stranger.pen.kid,
        iss: w.rb.pen.iss.clone(),
    };
    let wd = w
        .withdraw(&forged, &w.stranger, &dec.st, &w.head_b, 1_360)
        .await;
    let wrow = RowId::of_statement(&wd).unwrap();
    let dir = w.store.federation_directory();
    let kept = w.put(&wd).await
        && ciris_persist::ask::rows::rows_naming_role(dir.as_ref(), &dec.row, "target")
            .await
            .expect("naming")
            .contains(&wrow);
    f.check(kept, || {
        "the forged withdrawal is not held: the negative would prove nothing".into()
    });
    let s = w.state().await;
    f.check(s == ProposalState::Declined, || {
        format!("a third party's withdrawal of the decline: {s:?}, wanted Declined")
    });
    f.done("precedence and who withdraws");
}

/// The anchor is the PROPOSAL (signed at 1_200), not the reply's own instant:
/// a device ended before it does not answer it, however the reply is dated; a
/// device that joined after it does.
async fn device_replies_anchor_at_the_proposal(dsn: &str, _b: &str) {
    let mut f = Fails::default();
    for (dec_at, tag) in [(1_050, "back-dated"), (1_350, "dated after")] {
        let w = world(dsn, None).await;
        w.put(&w.prop_st).await;
        f.check(w.revoke_device(1_100, None).await, || {
            format!("{tag}: the device's revocation was refused")
        });
        let dec = w.decline(dec_at, true).await;
        let held = w.put(&dec.st).await && w.answers_hold(&dec.row).await;
        f.check(held, || format!("{tag}: the reply is not held (vacuous)"));
        let s = w.state().await;
        f.check(s == ProposalState::Open, || {
            format!("{tag}: a decline of a device revoked before the proposal: {s:?}, wanted Open")
        });
        // and the duty does not refuse on it
        let acc = w.acceptance(1_300).await;
        w.put(&acc.st).await;
        let d = w
            .store
            .widening_draft(&w.ra.pen, &w.change(), &acc.row, None, w.base + 1_400)
            .await;
        f.check(d.is_ok(), || {
            format!("{tag}: duty over an ex-device's decline: {d:?}")
        });
    }
    // a device that joins AFTER the proposal answers it.
    let w = world_with(dsn, None, 1_500).await;
    w.put(&w.prop_st).await;
    let dec = w.decline(1_550, true).await;
    let held = w.put(&dec.st).await && w.answers_hold(&dec.row).await;
    f.check(held, || "late device: the reply is not held".into());
    let s = w.state().await;
    f.check(s == ProposalState::Declined, || {
        format!("a decline of a device that joined after the proposal: {s:?}, wanted Declined")
    });
    f.done("device replies anchor at the proposal");
}

/// The invitee's self roster, {person, device, d2}, EVICTS the device (a
/// counted eviction: the person's row, d2's assent) effective at `effective`
/// (ms after `base`). The roster steps all precede the eviction. True when the
/// eviction concluded.
async fn evict_the_device(w: &World, effective: u64) -> bool {
    evict_the_device_with(w, effective, false).await.0
}

/// As [`evict_the_device`]; `withhold_yes` keeps the device's assent to d2's
/// addition OUT of the store (the eviction stands on it, so its conclusion
/// waits). Returns (concluded, that assent's statement).
async fn evict_the_device_with(w: &World, effective: u64, withhold_yes: bool) -> (bool, Vec<u8>) {
    let d2 = person("sqlite::memory:", "user").await;
    let rec = key_record(&KeyRecord {
        key: &d2.key,
        identity_types: &["user"],
        asserted_at_ms: w.base + 1_020,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&w.rb.pen.iss),
    })
    .expect("d2 record");
    let rec_st = d2.engine.sign_draft(&rec).await.expect("sign");
    w.put(&rec_st).await;
    let add = occurrence(
        &w.rb.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &w.rb.pen.iss,
            occurrence_key_id: &d2.pen.iss,
            device_class: "phone",
            asserted_at_ms: w.base + 1_060,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &w.occ_row.0,
            further_heads: &[],
            cites: &[],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("add d2");
    let add_st = w.rb.engine.sign_draft(&add).await.expect("sign");
    let add_voice = d2
        .engine
        .sign_draft(&further_voice(&add_st, &d2.pen).expect("voice"))
        .await
        .expect("sign");
    let add_row = RowId::of_statement(&add_st).unwrap();
    w.put(&add_st).await;
    w.put(&add_voice).await;
    let dir = w.store.federation_directory();
    let vote = |who: &Person, proposal: RowId, at: u64| {
        let dir = dir.clone();
        let (fed, who_pen) = (w.rb.pen.iss.clone(), who.pen.clone());
        let engine = who.engine.clone();
        async move {
            let d = roster_vote(
                dir.as_ref(),
                &who_pen,
                VoteState::Assent,
                &fed,
                &proposal.0,
                &fed,
                None,
                at,
            )
            .await
            .expect("vote draft");
            engine.sign_draft(&d).await.expect("sign")
        }
    };
    // the device (D1) assents to d2's addition: it lands
    let yes = vote(&w.d, add_row, w.base + 1_080).await;
    let yes_row = RowId::of_statement(&yes).unwrap();
    if !withhold_yes {
        w.put(&yes).await;
    }
    // the person evicts the device; d2 assents
    let ev = evict_device(
        &w.rb.pen,
        &Eviction {
            placement: GrantPlacement::SelfScope,
            identity_key_id: &w.rb.pen.iss,
            occurrence_key_id: &w.d.pen.iss,
            author: None,
            for_key_id: None,
            revoked_at_ms: w.base + effective,
            effective_at_ms: w.base + effective,
            head: &add_row.0,
            further_heads: &[],
            cites: &[w.head_b.0, yes_row.0],
            trusted_through: &[],
            asserted_at_ms: w.base + effective,
        },
    )
    .expect("eviction");
    let ev_st = w.rb.engine.sign_draft(&ev).await.expect("sign");
    let ev_row = RowId::of_statement(&ev_st).unwrap();
    w.put(&ev_st).await;
    let ev_yes = vote(&d2, ev_row, w.base + effective + 1).await;
    w.put(&ev_yes).await;
    let concluded = matches!(
        ciris_persist::ask::seats::row_concluded(dir.as_ref(), &ev_row).await,
        Ok(true)
    );
    (concluded, yes)
}

/// THE LOST PHONE: a device the self roster evicted BEFORE the proposal signs
/// a decline: the proposal does not read Declined, and the duty does not
/// refuse. A device evicted AFTER the proposal keeps its held decline.
async fn an_evicted_device_does_not_answer(dsn: &str, _b: &str) {
    let mut f = Fails::default();
    // evicted (effective 1_100) before the proposal (1_200): its decline,
    // dated after, does not count.
    let w = world(dsn, None).await;
    w.put(&w.prop_st).await;
    f.check(evict_the_device(&w, 1_100).await, || {
        "the eviction did not conclude (fixture)".into()
    });
    let dec = w.decline(1_350, true).await;
    let held = w.put(&dec.st).await && w.answers_hold(&dec.row).await;
    f.check(held, || {
        "the evicted device's decline is not held (vacuous)".into()
    });
    let s = w.state().await;
    f.check(s == ProposalState::Open, || {
        format!("a decline of a device evicted before the proposal: {s:?}, wanted Open")
    });
    let acc = w.acceptance(1_300).await;
    w.put(&acc.st).await;
    let d = w
        .store
        .widening_draft(&w.ra.pen, &w.change(), &acc.row, None, w.base + 1_400)
        .await;
    f.check(d.is_ok(), || {
        format!("duty over an evicted device's decline: {d:?}")
    });
    // evicted (effective 1_300) AFTER the proposal: the decline signed at
    // 1_250 stands.
    let w = world(dsn, None).await;
    w.put(&w.prop_st).await;
    let dec = w.decline(1_250, true).await;
    let held = w.put(&dec.st).await && w.answers_hold(&dec.row).await;
    f.check(held, || {
        "the later-evicted device's decline is not held".into()
    });
    f.check(evict_the_device(&w, 1_300).await, || {
        "the second eviction did not conclude (fixture)".into()
    });
    let s = w.state().await;
    f.check(s == ProposalState::Declined, || {
        format!("a decline of a device evicted after the proposal: {s:?}, wanted Declined")
    });
    f.done("an evicted device does not answer");
}

/// The eviction row is held but its past is not (the assent it stands on is
/// withheld): the reading WAITS on it, the evicted phone's reply is not
/// counted meanwhile, the duty neither refuses nor passes; when the assent
/// lands the eviction concludes and the reply stays out.
async fn a_waiting_eviction_waits(dsn: &str, _b: &str) {
    let mut f = Fails::default();
    let w = world(dsn, None).await;
    w.put(&w.prop_st).await;
    let (concluded, yes) = evict_the_device_with(&w, 1_100, true).await;
    f.check(!concluded, || {
        "fixture: the eviction concluded without its past".into()
    });
    let dec = w.decline(1_350, true).await;
    let held = w.put(&dec.st).await && w.answers_hold(&dec.row).await;
    f.check(held, || "the device's decline is not held (vacuous)".into());
    let acc = w.acceptance(1_300).await;
    w.put(&acc.st).await;
    let r = w
        .store
        .proposal_reading(&w.prop_row)
        .await
        .expect("reading");
    f.check(!r.waiting.is_empty(), || {
        format!("a reading over an eviction with a missing past did not wait: {r:?}")
    });
    f.check(r.declines.is_empty(), || {
        format!("the phone's decline counted while the eviction's past is missing: {r:?}")
    });
    let d = w
        .store
        .widening_draft(&w.ra.pen, &w.change(), &acc.row, None, w.base + 1_400)
        .await;
    f.check(matches!(d, Err(WideningError::Waiting { .. })), || {
        format!("duty over a waiting eviction (neither refuse nor pass): {d:?}")
    });
    // the assent lands: the eviction concludes, the reply stays out, the duty passes.
    w.put(&yes).await;
    let s = w.state().await;
    f.check(s == ProposalState::Accepted, || {
        format!("after the assent landed: {s:?}, wanted Accepted")
    });
    f.done("a waiting eviction waits");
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
        .expect("test thread");
}

macro_rules! both {
    ($name:ident, $body:ident) => {
        mod $name {
            use super::*;
            #[test]
            fn sqlite() {
                big(|| $body("sqlite::memory:", ""));
            }
            #[cfg(feature = "postgres")]
            #[test]
            fn postgres() {
                big(|| async {
                    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                        return;
                    };
                    $body(&dsn, "").await;
                    fresh_pg::drop_pg(&base, &name).await;
                });
            }
        }
    };
}

both!(admitted, both_admitted_and_widening_seats);
both!(duty, duty_refuses_draft_and_cosign);
both!(reading, proposal_reads_five_answers);
both!(
    withdrawn_acceptance,
    a_withdrawn_acceptance_is_terminal_and_the_invitee_may_answer_again
);
both!(seal, seal_is_owed_until_the_invitee_answers);
both!(revoked_device, replies_stand_after_the_device_is_revoked);
both!(stranger_voice, a_strangers_voice_does_not_hide_the_reply);
both!(scope, duty_scope);
both!(precedence, precedence_and_who_withdraws);
both!(anchor, device_replies_anchor_at_the_proposal);
both!(lost_phone, an_evicted_device_does_not_answer);
both!(waiting_eviction, a_waiting_eviction_waits);
