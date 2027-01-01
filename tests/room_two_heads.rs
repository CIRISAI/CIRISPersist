//! v63.7.0 (CIRISServer#1124; CC 2.6.1.3, 2.6.1.4, 2.7.8) -- **two admissions at
//! one head**. A private room of two, `a` and `b`. `c` and `d` are admitted over
//! the same roster head, each with both voices: the room has two heads, and no
//! head seats both newcomers. A key grant between them names both heads and is
//! read at their fold. The next change names both and joins them.
//!
//! On sqlite and postgres.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::key_grants::{grant_reading, grantable_all, GrantReading, GrantSigner};
use ciris_persist::ask::produce::{
    accept_invitation, counted_removal, counted_widening, found_room, further_voice, key_grant,
    key_record, propose_member, Change, Founder, Founding, GrantAt, GrantAxis, GrantTo, GroupKind,
    KeyRecord, Pen, Proposal, RoomKeyFacts, RoomVoice, VoiceEntries,
};
use ciris_persist::ask::seats::{group_id32, roster_heads};
use ciris_persist::federation::edition2::emit::Draft;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

const DAY: u64 = 86_400_000;
const NONE: VoiceEntries<'static> = VoiceEntries::NoneCited;
const WRAP: &str = "x25519_mlkem768_aes256_gcm_hkdf_sha256";

fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
}

/// A member: a room key, and the store of the device that holds it.
struct Member {
    store: Engine,
    record: RowId,
    pen: Pen,
    key: ciris_crypto::composite::CompositePublicKey,
}

async fn member(dsn: &str) -> Member {
    let seed = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "two-heads").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("two-heads-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("two-heads".into()),
    ));
    let store = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("store");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    Member {
        store,
        record: RowId([0; 32]),
        pen: Pen { kid, iss },
        key,
    }
}

async fn sign(m: &Member, d: &Draft) -> Vec<u8> {
    m.store.sign_draft(d).await.expect("sign")
}

/// The room key's record: the first row of its voice in the room.
async fn room_record(m: &Member, group: &str, at: u64) -> Vec<u8> {
    let person = ciris_verify_core::edition2::identity_ref(&fresh());
    let commitment =
        ciris_verify_core::edition2::room::seat_commitment(group, &m.pen.kid, &person, &fresh())
            .expect("commitment");
    let xw = vec![0x42u8; 1216];
    let d = key_record(&KeyRecord {
        key: &m.key,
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
    sign(m, &d).await
}

fn row(st: &[u8]) -> RowId {
    RowId::of_statement(st).expect("row id")
}

struct Room {
    store: Engine,
    group: String,
    at: u64,
}

impl Room {
    async fn put(&self, what: &str, st: &[u8]) -> RowId {
        let out = self.store.put_edition2_statement(st, None).await;
        out.unwrap_or_else(|e| panic!("{what}: {e}"));
        row(st)
    }

    async fn heads(&self) -> BTreeSet<RowId> {
        let dir = self.store.federation_directory();
        let gid = group_id32(&self.group).unwrap();
        let h = roster_heads(dir.as_ref(), &gid).await.expect("room");
        h.heads.into_iter().collect()
    }

    /// `m` invited by the first of `voices`, accepted, and admitted over `head`
    /// (and `further`) with every one of `voices`.
    async fn admit(
        &mut self,
        m: &Member,
        voices: &[&Member],
        head: &RowId,
        further: &[[u8; 32]],
    ) -> RowId {
        self.at += 1000;
        let (a, at) = (voices[0], self.at);
        let prop = propose_member(
            &a.pen,
            &m.pen.iss,
            &Proposal {
                kind: GroupKind::Community,
                group: &self.group,
                head: &head.0,
                role: None,
                asserted_at_ms: at,
                expires_at_ms: at + 7 * DAY,
                voice: RoomVoice::Private(&a.record.0),
                voice_entries: NONE,
            },
        )
        .expect("proposal");
        let prop = self.put("proposal", &sign(a, &prop).await).await;
        let acc = accept_invitation(
            &m.pen,
            GroupKind::Community,
            &self.group,
            &prop.0,
            None,
            &RoomVoice::Private(&m.record.0),
            &[],
            at + 10,
        )
        .expect("acceptance");
        let acc = self.put("acceptance", &sign(m, &acc).await).await;
        let change = Change {
            kind: GroupKind::Community,
            group: &self.group,
            member: &m.pen.iss,
            head: &head.0,
            further_heads: further,
            effective_at_ms: at + 20,
            asserted_at_ms: at + 20,
            voice: RoomVoice::Private(&a.record.0),
            voice_entries: NONE,
        };
        let d = counted_widening(&a.pen, &change, &acc.0, None, at + 20).expect("widening");
        self.voiced("widening", &d, voices).await
    }

    async fn voiced(&self, what: &str, d: &Draft, voices: &[&Member]) -> RowId {
        let st = sign(voices[0], d).await;
        let id = self.put(what, &st).await;
        for v in &voices[1..] {
            let more = further_voice(&st, &v.pen).expect("voice");
            self.put(what, &sign(v, &more).await).await;
        }
        id
    }

    /// Whether a grant by `from` to `to`, at `head` and `further`, concludes.
    async fn grant(
        &mut self,
        from: &Member,
        to: &Member,
        head: &RowId,
        further: &[[u8; 32]],
    ) -> bool {
        self.at += 1000;
        let roster = [to.record];
        let d = key_grant(
            &from.pen,
            &GrantTo {
                voice: &to.pen.iss,
                key: &to.pen.iss,
                roster: &roster,
            },
            &GrantAxis::Epoch {
                community: &self.group,
                minter: &from.pen.iss,
                epoch: 1,
            },
            &GrantAt::PrivateRoom {
                kind: GroupKind::Community,
                id: &self.group,
                head: &head.0,
                further_heads: further,
                voice: &from.record.0,
            },
            WRAP,
            b"a wrap",
            self.at,
        )
        .expect("grant");
        let id = self.put("grant", &sign(from, &d).await).await;
        let dir = self.store.federation_directory();
        let got = grant_reading(dir.as_ref(), &id).await.expect("reading");
        matches!(got, GrantReading::Concludes { .. })
    }

    /// The heads `grantable_all` says a grant of a new mint of `from` names, by
    /// recipient.
    async fn names(&self, from: &Member) -> BTreeMap<String, (Option<RowId>, Vec<RowId>)> {
        let dir = self.store.federation_directory();
        let me = GrantSigner {
            voice: &from.pen.iss,
            key: &from.pen.iss,
        };
        let mint = [(from.pen.iss.clone(), 9)];
        let got = grantable_all(dir.as_ref(), &self.group, &mint, me).await;
        let got = got.expect("grantable");
        assert_eq!(got.mints.len(), 1, "{got:?}");
        got.mints[0]
            .to
            .iter()
            .map(|r| {
                assert!(r.cite.is_empty() || r.further_heads.is_empty(), "{r:?}");
                (r.to.voice.clone(), (r.head, r.further_heads.clone()))
            })
            .collect()
    }
}

/// A private room of the first two of five people, and its founding version.
async fn room_of_two(dsn: &str) -> (Room, Vec<Member>, RowId) {
    let mut ms = Vec::new();
    for _ in 0..5 {
        ms.push(member("sqlite::memory:").await);
    }
    let t0 = now_ms() - 4 * DAY;
    let nonce = fresh();
    let founders = [ms[0].pen.iss.clone(), ms[1].pen.iss.clone()];
    let founders = [founders[0].as_str(), founders[1].as_str()];
    let group = ciris_persist::federation::edition2::group_id::derive_group_id(
        "community",
        &founders,
        t0,
        &nonce,
    );
    let room = Room {
        store: member(dsn).await.store,
        group: group.clone(),
        at: t0,
    };
    for m in &mut ms {
        let rec = room_record(m, &group, t0 - 100).await;
        m.record = room.put("record", &rec).await;
    }
    let (a, b) = (&ms[0], &ms[1]);
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "two heads",
            founders: &founders.map(|k| Founder {
                key: k.to_owned(),
                role: None,
            }),
            duty_holders: &[("moderate", &[founders[0]])],
            consensus_protocol: "majority",
            founded_at_ms: t0,
            nonce: &nonce,
            membership: Some("private"),
            cites: &[a.record.0, b.record.0],
            voice: Some(&a.record.0),
        },
    )
    .expect("found");
    let first = room.voiced("founding", &founded.draft, &[a, b]).await;
    assert_eq!(room.heads().await, BTreeSet::from([first]));
    (room, ms, first)
}

async fn two_heads(dsn: &str) {
    let (mut room, ms, first) = room_of_two(dsn).await;
    let (a, b, c, d, e) = (&ms[0], &ms[1], &ms[2], &ms[3], &ms[4]);

    // Both admissions waited for b, at the same head.
    let with_c = room.admit(c, &[a, b], &first, &[]).await;
    let with_d = room.admit(d, &[a, b], &first, &[]).await;
    assert_eq!(room.heads().await, BTreeSet::from([with_c, with_d]));

    // No one head seats c and d: a grant between them names both, and only so
    // does it conclude. One to a or b names one head, as before.
    let least = with_c.min(with_d);
    let other = with_c.max(with_d);
    let names = room.names(c).await;
    assert_eq!(names[&d.pen.iss], (Some(least), vec![other]));
    for who in [a, b, c] {
        assert_eq!(names[&who.pen.iss], (Some(with_c), vec![]));
    }
    assert!(!room.grant(c, d, &with_c, &[]).await);
    assert!(room.grant(c, d, &least, &[other.0]).await);
    assert!(room.grant(d, c, &least, &[other.0]).await);

    // The next change names both heads and is the one head after it.
    let with_e = room.admit(e, &[a, b, c], &with_c, &[with_d.0]).await;
    assert_eq!(room.heads().await, BTreeSet::from([with_e]));
    assert_eq!(
        room.names(c).await[&d.pen.iss],
        (Some(with_e), Vec::new()),
        "one head seats both again"
    );
    assert!(room.grant(c, d, &with_e, &[]).await);
}

/// Two admissions at one head, and then somebody is removed over both heads: the
/// room has one head, without them. A newcomer is a voice of it.
async fn removal_joins(dsn: &str) {
    let (mut room, ms, first) = room_of_two(dsn).await;
    let (a, b, c, d) = (&ms[0], &ms[1], &ms[2], &ms[3]);
    let with_c = room.admit(c, &[a, b], &first, &[]).await;
    let with_d = room.admit(d, &[a, b], &first, &[]).await;
    room.at += 1000;
    let further = [with_d.0];
    let change = Change {
        kind: GroupKind::Community,
        group: &room.group,
        member: &b.pen.iss,
        head: &with_c.0,
        further_heads: &further,
        effective_at_ms: room.at,
        asserted_at_ms: room.at,
        voice: RoomVoice::Private(&a.record.0),
        voice_entries: NONE,
    };
    let out = counted_removal(&a.pen, &change, room.at, &[], None).expect("removal");
    // Three of four: d is seated at the other head only.
    let gone = room.voiced("removal", &out, &[a, c, d]).await;
    assert_eq!(room.heads().await, BTreeSet::from([gone]));
    let left: BTreeSet<String> = room.names(c).await.into_keys().collect();
    let want = [a, c, d].map(|m| m.pen.iss.clone());
    assert_eq!(left, BTreeSet::from(want));
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_two_heads() {
    two_heads("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_two_heads() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    two_heads(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_removal_over_both_heads_joins_them() {
    removal_joins("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_removal_over_both_heads_joins_them() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    removal_joins(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}
