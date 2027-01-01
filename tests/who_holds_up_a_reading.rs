//! v63.10.0 — **nobody holds up a reading.** A row waits for the rows it names, and only the
//! row does. A room, a person's device list and the MLS state of a room are read over the
//! rows whose past is whole and that say something the rules can read. Whoever signed any
//! other row, it changes nothing and stops nothing: a stranger, a member who was put out,
//! or a member. What a member signed is named with what it waits for, and is read once that
//! is here.
//!
//! One thing is waited for: a member's Commit (or another row of theirs in the group), for
//! whoever extends the group beside it would split it.
//!
//! Every row here is signed and goes through the door, which keeps it.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;
#[allow(unused_macros)]
#[path = "common/unread_world.rs"]
mod world;

use ciris_persist::ask::key_grants::grantable;
use ciris_persist::ask::mls::{MlsError, MlsGroup, Trees};
use ciris_persist::ask::moderation::objection_raised;
use ciris_persist::ask::produce::mls::{
    commit, key_package, CommitFacts, CommitMls, KeyPackageFacts, MlsRoom,
};
use ciris_persist::ask::produce::{
    accept_invitation, counted_removal, counted_widening, duty_conferral, evict_device,
    further_voice, key_grant, key_record, occurrence, owner_binding, propose_member, resign,
    revoke_key, BindingScope, Change, DutyConferral, Eviction, GrantAt, GrantAxis, GrantPlacement,
    GrantTo, GroupKind, KeyRecord, KeyRevocation, Pen, Proposal, ResignRefs, RoomVoice,
    VoiceEntries, WRAP_ALGORITHMS,
};
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::ask::seats::{
    concluded_room, group_id32, group_text, pending_of, person_keys, person_keys_read,
    rows_left_out, AskError,
};
use ciris_persist::federation::edition2::emit::{
    draft_row, family_of_statement, sorted_map, Draft,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::store::HeldObject;
use ciris_verify_core::cde::{self, Value};
use std::collections::BTreeSet;
use world::{
    ack_over, add_at, held_and_landed, held_naming, person, put, records_for_two_rooms, redraft,
    set_member, sign, t, two_scope_delegation, with_also_cites, with_ref, world, Person, World,
};

/// A row nobody has.
const GONE: [u8; 32] = [0x77; 32];
const AT: u64 = 1_700_000_000_000;

fn id(st: &[u8]) -> RowId {
    RowId::of_statement(st).expect("row id")
}

/// `d` of `who`, about `sub`, that also cites a row nobody has.
async fn citing(who: &Person, d: &Draft, sub: &str) -> Vec<u8> {
    let plain = sign(who, d).await;
    let (family, row_type) = family_of_statement(&plain).expect("a family");
    let e = redraft(&who.pen, d, sub, &row_type, &family, |m| {
        with_also_cites(m, &[GONE])
    });
    sign(who, &e).await
}

/// Who signs the rows that nobody waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Who {
    /// A key that never sat in the room.
    Stranger,
    /// A member who was put out.
    Former,
    Member,
}

/// What somebody can sign about a room, or about the device list of its member `ra`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    // ---- rows that name a row nobody has
    Duty,
    Widening,
    Removal,
    Resignation,
    Proposal,
    /// An acceptance of a proposal of one's own.
    Acceptance,
    /// An objection to a proposal of one's own.
    OwnObjection,
    /// An objection to the founding.
    Objection,
    /// The removal of `ra`'s key from `ra`'s list, kept at `self`, or for everybody.
    Eviction {
        public: bool,
    },
    /// The binding of a node in its owner's voice alone, on behalf of the room.
    HalfBinding,
    /// Two rows of the room's MLS group.
    KeyPackage,
    Commit,
    // ---- rows that are whole
    /// A receipt over two acts of the room, and a conferral of two duties: the Kernel reads
    /// neither.
    Receipt,
    TwoDuties,
    /// A claim that `ra`'s key has ended, which cites one of the two above, or the record
    /// of a device that is on no list.
    ClaimOverReceipt,
    ClaimOverRecord,
    /// A removal that names such a record among its heads.
    RemovalOverRecord,
    /// A receipt over two acts that also cites a signed object the node holds.
    ReceiptOverObject,
    /// A key grant that names a mint of `ra` for the room and is placed in a family of the
    /// signer's own.
    Grant,
    /// A step of a window over the founding, which opens none, beside a renewal of the
    /// signer's own record that names a row nobody has.
    Window,
    /// Such a step and its landing.
    Landing,
}

const KINDS: [Kind; 22] = [
    Kind::Duty,
    Kind::Widening,
    Kind::Removal,
    Kind::Resignation,
    Kind::Proposal,
    Kind::Acceptance,
    Kind::OwnObjection,
    Kind::Objection,
    Kind::Eviction { public: false },
    Kind::Eviction { public: true },
    Kind::HalfBinding,
    Kind::KeyPackage,
    Kind::Commit,
    Kind::Receipt,
    Kind::TwoDuties,
    Kind::ClaimOverReceipt,
    Kind::ClaimOverRecord,
    Kind::RemovalOverRecord,
    Kind::ReceiptOverObject,
    Kind::Grant,
    Kind::Window,
    Kind::Landing,
];

impl Kind {
    fn of_the_group(self) -> bool {
        matches!(self, Kind::KeyPackage | Kind::Commit)
    }
}

/// The rows of `kind` that `who` signs, the one it is about last.
async fn rows(dsn: &str, w: &World, who: &Person, kind: Kind) -> Vec<Vec<u8>> {
    let (me, pen) = (who.pen.iss.as_str(), &who.pen);
    let change = |member| Change {
        voice_entries: VoiceEntries::NoneCited,
        kind: GroupKind::Community,
        group: &w.group,
        member,
        head: &w.head.0,
        further_heads: &[],
        effective_at_ms: AT,
        asserted_at_ms: AT,
        voice: RoomVoice::Public,
    };
    let proposal = Proposal {
        kind: GroupKind::Community,
        group: &w.group,
        head: &w.head.0,
        role: None,
        asserted_at_ms: AT,
        expires_at_ms: AT + 86_400_000,
        voice: RoomVoice::Public,
        voice_entries: VoiceEntries::NoneCited,
    };
    let own_proposal = async || sign(who, &propose_member(pen, me, &proposal).unwrap()).await;
    let at_the_room = MlsRoom {
        kind: GroupKind::Community,
        group: &w.group,
    };
    match kind {
        Kind::Duty => {
            let d = DutyConferral {
                voice_entries: VoiceEntries::NoneCited,
                delegate: me,
                duty: "moderate",
                valid_until_ms: None,
                room: &w.group,
                head: &w.head.0,
                asserted_at_ms: AT,
            };
            vec![citing(who, &duty_conferral(pen, &d).unwrap(), me).await]
        }
        Kind::Widening => {
            let d = counted_widening(pen, &change(me), &w.head.0, None, AT).unwrap();
            vec![citing(who, &d, me).await]
        }
        Kind::Removal => {
            let m = w.rc.pen.iss.as_str();
            let d = counted_removal(pen, &change(m), AT, &[], None).unwrap();
            vec![citing(who, &d, m).await]
        }
        Kind::Resignation => {
            let refs = ResignRefs::PublicRoom {
                head: &w.head.0,
                voice: None,
                cites: &[],
                trusted_through: &[],
            };
            let d = resign(pen, GroupKind::Community, &w.group, &refs, None, AT).unwrap();
            vec![citing(who, &d, me).await]
        }
        Kind::Proposal => {
            let d = propose_member(pen, me, &proposal).unwrap();
            vec![citing(who, &d, me).await]
        }
        Kind::Acceptance => {
            let p = own_proposal().await;
            let (group, to, voice) = (&w.group, id(&p).0, RoomVoice::Public);
            let d = accept_invitation(
                pen,
                GroupKind::Community,
                group,
                &to,
                None,
                &voice,
                &[],
                AT + 1,
            );
            let a = citing(who, &d.unwrap(), me).await;
            vec![p, a]
        }
        Kind::OwnObjection => {
            let p = own_proposal().await;
            let d = objection_raised(pen, &w.act(AT), &id(&p).0, None).unwrap();
            let o = citing(who, &d, me).await;
            vec![p, o]
        }
        Kind::Objection => {
            let d = objection_raised(pen, &w.act(AT), &w.head.0, None).unwrap();
            vec![citing(who, &d, me).await]
        }
        Kind::Eviction { public } => {
            let ra = w.ra.pen.iss.as_str();
            let d = Eviction {
                placement: if public {
                    GrantPlacement::Federation
                } else {
                    GrantPlacement::SelfScope
                },
                identity_key_id: ra,
                occurrence_key_id: ra,
                author: None,
                for_key_id: None,
                revoked_at_ms: AT,
                effective_at_ms: AT,
                head: &id(&w.ra.record).0,
                further_heads: &[],
                cites: &[GONE],
                trusted_through: &[],
                asserted_at_ms: AT,
            };
            vec![sign(who, &evict_device(pen, &d).unwrap()).await]
        }
        Kind::HalfBinding => {
            let node = person(dsn).await;
            let scopes = ["infra:network_presence".to_owned()];
            let at = BindingScope::Federation;
            let d = owner_binding(pen, &node.pen.iss, &scopes, &at, AT).unwrap();
            let plain = sign(who, &d).await;
            let (family, row_type) = family_of_statement(&plain).expect("a family");
            let e = redraft(pen, &d, &node.pen.iss, &row_type, &family, |m| {
                set_member(m, "on_behalf_of", t(&w.group));
                let founding = ciris_verify_core::edition2::row_ref(&w.head.0);
                with_ref(m, "head", founding);
            });
            vec![sign(who, &e).await]
        }
        Kind::KeyPackage => {
            let facts = KeyPackageFacts {
                room: at_the_room,
                message: b"a package",
                voice: RoomVoice::Public,
                suite: 77,
                last_resort: false,
                kem_xwing_pubkey: None,
                joined_at: Some(&GONE),
                asserted_at_ms: AT,
            };
            vec![sign(who, &key_package(pen, &facts).unwrap()).await]
        }
        Kind::Commit => {
            let facts = CommitFacts {
                room: at_the_room,
                message: b"a commit",
                head: &w.head.0,
                prev: Some(&GONE),
                further_heads: &[],
                further_prev: &[],
                spends: &[],
                follows: &[],
                mls: CommitMls { gen: 0, suite: 77 },
                call: None,
                tree: None,
                voice: RoomVoice::Public,
                asserted_at_ms: AT,
            };
            vec![sign(who, &commit(pen, &facts).unwrap()).await]
        }
        Kind::Receipt => vec![receipt(w, who).await],
        Kind::TwoDuties => vec![two_scope_delegation(w, who).await],
        Kind::ClaimOverReceipt => {
            let r = receipt(w, who).await;
            let claim = end(&w.ra, who, &[id(&r).0], &[]).await;
            vec![r, claim]
        }
        Kind::ClaimOverRecord => {
            let record = unlisted(dsn, me).await;
            let claim = end(&w.ra, who, &[id(&record).0], &[]).await;
            vec![record, claim]
        }
        Kind::RemovalOverRecord => {
            let record = unlisted(dsn, me).await;
            let m = w.rc.pen.iss.as_str();
            let over = [id(&record).0];
            let change = Change {
                further_heads: &over,
                ..change(m)
            };
            let d = counted_removal(pen, &change, AT, &[], None).unwrap();
            vec![record, sign(who, &d).await]
        }
        Kind::Landing => {
            let (step, landing) = held_and_landed(who, &w.head, AT).await;
            vec![step, landing]
        }
        Kind::ReceiptOverObject => {
            let object = hold_an_object(w).await;
            let plain = receipt(w, who).await;
            let (family, row_type) = family_of_statement(&plain).expect("a family");
            let cites = Value::Array(vec![ciris_verify_core::edition2::row_ref(&object)]);
            let d = draft_of(who, &plain, &row_type, &family, |m| {
                inner(inner(m, "refs"), "also").push((t("cites"), cites));
            });
            vec![sign(who, &d).await]
        }
        Kind::Grant => {
            let to = GrantTo {
                voice: me,
                key: me,
                roster: &[],
            };
            let axis = GrantAxis::Epoch {
                community: &w.group,
                minter: &w.ra.pen.iss,
                epoch: 1,
            };
            let place = GrantAt::Room {
                kind: GroupKind::Community,
                id: &w.group,
                head: &w.head.0,
                further_heads: &[],
            };
            let d = key_grant(pen, &to, &axis, &place, WRAP_ALGORITHMS[0], b"wrapped", AT);
            let plain = sign(who, &d.unwrap()).await;
            let (family, row_type) = family_of_statement(&plain).expect("a family");
            let own = group_text(&world::fresh());
            let d = draft_of(who, &plain, &row_type, &family, |m| {
                m.retain(|(k, _)| *k != t("community_id"));
                set_member(m, "cohort_scope", t("family"));
                set_member(m, "family_id", t(&own));
                with_ref(m, "head", ciris_verify_core::edition2::row_ref(&GONE));
            });
            vec![sign(who, &d).await]
        }
        Kind::Window => {
            let seen = ack_over(w, who, &[w.head.0]).await;
            let family = ciris_persist::federation::edition2::emit::KEY_RECORD_FAMILY;
            let renewed = draft_of(who, &who.record, "scores", family, |m| {
                set_member(m, "asserted_at", Value::Uint(AT));
                with_ref(m, "target", ciris_verify_core::edition2::row_ref(&GONE));
            });
            let step = held_naming(w, who, &w.head.0);
            vec![seen, sign(who, &renewed).await, sign(who, &step).await]
        }
    }
}

/// The row `st` of `who`, about themselves, drafted again with `edit`.
fn draft_of(
    who: &Person,
    st: &[u8],
    row_type: &str,
    family: &str,
    edit: impl FnOnce(&mut Vec<(Value, Value)>),
) -> Draft {
    let row = decode_statement(st).expect("a statement");
    let Value::Map(mut m) = row.payload else {
        panic!("a map")
    };
    edit(&mut m);
    let pen = &who.pen;
    draft_row(
        &pen.kid,
        &pen.iss,
        &pen.iss,
        row_type,
        family,
        &sorted_map(m),
    )
    .expect("drafts")
}

/// The map the member `name` of `m` holds.
fn inner<'a>(m: &'a mut [(Value, Value)], name: &str) -> &'a mut Vec<(Value, Value)> {
    let at = m.iter().position(|(k, _)| *k == t(name));
    match &mut m[at.expect("the member")].1 {
        Value::Map(v) => v,
        v => panic!("a map: {v:?}"),
    }
}

/// A signed object that is no row, as a genesis bundle is, held by the node.
async fn hold_an_object(w: &World) -> [u8; 32] {
    let object = world::fresh();
    let protected = cde::encode(&Value::Map(vec![(
        Value::Uint(16),
        t("ceg-genesis-bundle/2"),
    )]));
    let payload = cde::encode(&Value::Map(vec![(t("refs"), Value::Map(vec![]))]));
    let bytes = cde::encode(&Value::Tag(
        18,
        Box::new(Value::Array(vec![
            Value::Bytes(protected),
            Value::Map(vec![]),
            Value::Bytes(payload),
            Value::Bytes(vec![0; 64]),
        ])),
    ));
    let dir = w.engine().federation_directory();
    dir.put_edition2_object(&HeldObject {
        object_id: RowId(object),
        statement_id: world::fresh(),
        typ: "ceg-genesis-bundle/2".to_owned(),
        kid: world::fresh(),
        iss: "somebody".to_owned(),
        bytes,
    })
    .await
    .expect("the object is held");
    object
}

/// The record of a new device of `person`'s, which is on no list.
async fn unlisted(dsn: &str, person_key: &str) -> Vec<u8> {
    let device = person(dsn).await;
    let record = KeyRecord {
        key: &device.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(person_key),
    };
    sign(&device, &key_record(&record).unwrap()).await
}

/// `who`'s receipt over two acts: the founding of the room and `who`'s own record.
async fn receipt(w: &World, who: &Person) -> Vec<u8> {
    ack_over(w, who, &[w.head.0, id(&who.record).0]).await
}

/// `by`'s row that says the key of `who` has ended.
async fn end(who: &Person, by: &Person, cites: &[[u8; 32]], trusted: &[[u8; 32]]) -> Vec<u8> {
    let d = KeyRevocation {
        revoked_key: &who.pen.iss,
        revoked_after_ms: Some(AT),
        placement: GrantPlacement::Federation,
        cites,
        trusted_through: trusted,
        asserted_at_ms: AT + 1_000,
    };
    sign(by, &revoke_key(&by.pen, &d).unwrap()).await
}

/// What is read: the room, the device list of its member `ra`, and the MLS state.
#[derive(Debug, PartialEq)]
struct Read {
    room: BTreeSet<String>,
    list: BTreeSet<String>,
    group: Result<String, Vec<RowId>>,
    /// Who is still to be given the first mint of `ra`.
    mint: String,
}

async fn read(w: &World, said: &str) -> Read {
    let dir = w.engine().federation_directory();
    let list = person_keys(dir.as_ref(), &w.ra.pen.iss).await;
    let gid = group_id32(&w.group).expect("a group id");
    let chat = MlsGroup::Chat { gen: 0 };
    let group = w
        .engine()
        .mls_commit_head(&gid, &[], chat, Trees::Unstated)
        .await;
    let mint = grantable(dir.as_ref(), &w.group, &w.ra.pen.iss, 1).await;
    let mint = mint.unwrap_or_else(|e| panic!("the mint, {said}: {e}"));
    Read {
        mint: format!("{:?} {:?}", mint.unreached, mint.pending),
        room: (w.room().await).unwrap_or_else(|e| panic!("the room, {said}: {e}")),
        list: list.unwrap_or_else(|e| panic!("the list, {said}: {e}")),
        group: match group {
            Ok(head) => Ok(format!("{head:?}")),
            Err(MlsError::Ask(AskError::Waiting { lacks, .. })) => Err(lacks),
            Err(e) => panic!("the MLS state, {said}: {e}"),
        },
    }
}

/// The rows of one signer change nothing: alone, then named as trusted by a stranger's
/// claim that the signer's key has ended, then by the key's own end.
async fn nobody(dsn: &str, by: Who) {
    let plain = KINDS.map(|kind| (kind, false));
    // Once more with a signer whose key is the key of two rooms besides.
    let two_rooms = [
        Kind::Grant,
        Kind::Commit,
        Kind::Objection,
        Kind::ClaimOverRecord,
    ];
    let two_rooms = two_rooms.map(|kind| (kind, true));
    for (kind, rooms) in plain.into_iter().chain(two_rooms) {
        let w = world(dsn).await;
        let y = person(dsn).await;
        put(w.engine(), &y.record, "another stranger's record").await;
        let who = if by == Who::Stranger { &w.x } else { &w.rb };
        if by == Who::Former {
            let (rm, second) = w.removal_of(&w.rb, 5_000).await;
            put(w.engine(), &rm, "a removal").await;
            put(w.engine(), &second, "its second voice").await;
        }
        if rooms {
            for st in records_for_two_rooms(who).await {
                put(w.engine(), &st, "a room key's record").await;
            }
        }
        let mut before = read(&w, "at first").await;
        assert_eq!(
            before.room.contains(&who.pen.iss),
            by == Who::Member,
            "{by:?}"
        );
        assert!(before.room.contains(&w.ra.pen.iss));
        let mut last = None;
        for st in rows(dsn, &w, who, kind).await {
            last = Some(put(w.engine(), &st, "the door keeps it").await);
        }
        let last = last.expect("a row");
        if by == Who::Member && kind.of_the_group() {
            before.group = Err(vec![RowId(GONE)]);
        }
        let mut held = vec![
            ("alone", None),
            (
                "trusted by a claim",
                Some(end(who, &y, &[], &[last.0]).await),
            ),
        ];
        // A member's own end is their leaving.
        if by != Who::Member {
            let own = end(who, who, &[], &[last.0]).await;
            held.push(("trusted by the key's own end", Some(own)));
        }
        for (when, st) in held {
            if let Some(st) = st {
                put(w.engine(), &st, "an end").await;
            }
            let said = format!("{kind:?} by {by:?} (two rooms: {rooms}), {when}");
            assert_eq!(read(&w, &said).await, before, "{said}");
        }
    }
}

async fn a_stranger(dsn: &str) {
    nobody(dsn, Who::Stranger).await;
}

async fn a_former_member(dsn: &str) {
    nobody(dsn, Who::Former).await;
}

async fn a_member(dsn: &str) {
    nobody(dsn, Who::Member).await;
}

/// What a member signed is named with what it waits for; what anybody else signed is not.
/// A removal two steps behind the missing row is named as well: here a member asks for
/// `ra`'s removal over a proposal that somebody who has left made.
async fn a_members_row_is_named(dsn: &str) {
    let w = world(dsn).await;
    let gid = group_id32(&w.group).expect("a group id");
    let dir = w.engine().federation_directory();
    let theirs = rows(dsn, &w, &w.x, Kind::Removal).await.remove(0);
    let theirs = put(w.engine(), &theirs, "a stranger's removal").await;
    let gap = rows(dsn, &w, &w.rb, Kind::Proposal).await.remove(0);
    let gap = put(w.engine(), &gap, "a proposal over a missing row").await;
    let (rm, second) = w.removal_of(&w.rb, 5_000).await;
    let out = put(w.engine(), &rm, "rb is put out").await;
    put(w.engine(), &second, "its second voice").await;
    let before = w.room().await.expect("the room");
    let change = Change {
        voice_entries: VoiceEntries::NoneCited,
        kind: GroupKind::Community,
        group: &w.group,
        member: &w.ra.pen.iss,
        head: &out.0,
        further_heads: &[gap.0],
        effective_at_ms: AT,
        asserted_at_ms: AT,
        voice: RoomVoice::Public,
    };
    let ours = counted_removal(&w.rc.pen, &change, AT, &[], None).unwrap();
    let ours = put(w.engine(), &sign(&w.rc, &ours).await, "a member's removal").await;
    let duty = rows(dsn, &w, &w.rc, Kind::Duty).await.remove(0);
    let duty = put(w.engine(), &duty, "a member's conferral").await;
    assert_eq!(w.room().await.expect("the room goes on"), before);
    let waits_for = |lacks: &[RowId]| lacks.contains(&RowId(GONE));
    let pending = pending_of(dir.as_ref(), &gid).await.expect("the pending");
    let of = |r: &RowId| pending.iter().find(|p| p.row == *r);
    assert!(of(&ours).is_some_and(|p| waits_for(&p.waiting_on)));
    assert!(of(&theirs).is_none(), "nobody's change is pending");
    let left = rows_left_out(dir.as_ref(), &gid).await.expect("left out");
    for (r, named) in [(ours, true), (duty, true), (theirs, false), (gap, false)] {
        let it = left.iter().find(|l| l.row == r);
        assert_eq!(it.is_some_and(|l| waits_for(&l.lacks)), named, "{r:?}");
    }
    // The person's list names the person's own rows alone.
    for who in [&w.x, &w.ra] {
        let ev = rows(dsn, &w, who, Kind::Eviction { public: true })
            .await
            .remove(0);
        put(w.engine(), &ev, "an eviction from ra's list").await;
    }
    let list = person_keys_read(dir.as_ref(), &w.ra.pen.iss)
        .await
        .expect("the list");
    assert!(list.keys.contains(&w.ra.pen.iss));
    let own = rows(dsn, &w, &w.ra, Kind::Eviction { public: true })
        .await
        .remove(0);
    let named: Vec<RowId> = list.left_out.iter().map(|l| l.row).collect();
    assert_eq!(named, [id(&own)]);
}

/// Two members invite somebody at once, and both invitations are accepted. When they leave,
/// their resignation does not say which of the two seats it gives up. The room is read on, the
/// row is named, and they are given nothing more; until they accept an invitation again.
async fn who_leaves_a_seat_taken_twice(dsn: &str) {
    let w = world(dsn).await;
    let (dir, x) = (w.engine().federation_directory(), &w.x.pen.iss);
    let gid = group_id32(&w.group).expect("a group id");
    let mut invited = Vec::new();
    for (by, other, at) in [(&w.ra, &w.rb, 2_000), (&w.rb, &w.ra, 2_500)] {
        invited.push(w.invites(by, &[other], &w.x, &[w.head], at).await);
    }
    assert_ne!(invited[0], invited[1]);
    // The next change stands on both.
    let change = Change {
        voice_entries: VoiceEntries::NoneCited,
        kind: GroupKind::Community,
        group: &w.group,
        member: &w.rc.pen.iss,
        head: &invited[0].0,
        further_heads: &[invited[1].0],
        effective_at_ms: 3_000,
        asserted_at_ms: 3_000,
        voice: RoomVoice::Public,
    };
    let d = counted_removal(&w.ra.pen, &change, 3_000, &[], None).expect("a removal");
    let st = sign(&w.ra, &d).await;
    let tip = w.put(&st, "the next change").await;
    for by in [&w.rb, &w.x] {
        let more = sign(by, &further_voice(&st, &by.pen).expect("voice")).await;
        w.put(&more, "its other voices").await;
    }
    let room = concluded_room(dir.as_ref(), &gid).await.expect("reads");
    assert!(room.wrap_keys().contains(x) && !room.roster().contains(&w.rc.pen.iss));
    let refs = ResignRefs::PublicRoom {
        head: &tip.0,
        voice: None,
        cites: &[],
        trusted_through: &[],
    };
    let d = resign(&w.x.pen, GroupKind::Community, &w.group, &refs, None, 4_000);
    let leaves = sign(&w.x, &d.expect("a resignation")).await;
    let leaves = w.put(&leaves, "they leave").await;
    let room = concluded_room(dir.as_ref(), &gid).await.expect("reads on");
    assert!(!room.wrap_keys().contains(x), "nothing more for them");
    assert!(room.wrap_to().iter().all(|to| to.voice != *x));
    assert!(room.wrap_keys().contains(&w.ra.pen.iss));
    let named = rows_left_out(dir.as_ref(), &gid).await.expect("the room");
    assert!(named.iter().any(|l| l.row == leaves && l.lacks.is_empty()));
    // They come back by another device of theirs, which they put away later.
    let laptop = person(dsn).await;
    let record = KeyRecord {
        key: &laptop.key,
        identity_types: &["user"],
        asserted_at_ms: 4_100,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(x),
    };
    let record = sign(&laptop, &key_record(&record).expect("a record")).await;
    let record = w.put(&record, "the other device's record").await;
    let head = id(&w.x.record);
    let d = occurrence(&w.x.pen, &add_at(&w.x, &head, &laptop, 4_200)).expect("an add");
    let add = sign(&w.x, &d).await;
    w.put(&add, "the other device").await;
    let more = sign(&laptop, &further_voice(&add, &laptop.pen).expect("voice")).await;
    w.put(&more, "it says so too").await;
    let (add, own) = (id(&add), laptop.pen.iss.clone());
    let laptop = Person {
        pen: Pen {
            kid: laptop.pen.kid,
            iss: x.clone(),
        },
        ..laptop
    };
    let places = [record.0, add.0];
    w.invites_by_a_key(&w.ra, &[&w.rb], &laptop, &places, &[tip], 5_000)
        .await;
    let room = concluded_room(dir.as_ref(), &gid).await.expect("reads");
    assert!(room.wrap_keys().contains(x), "they came back");
    let off = Eviction {
        placement: GrantPlacement::SelfScope,
        identity_key_id: x,
        occurrence_key_id: &own,
        author: None,
        for_key_id: None,
        revoked_at_ms: 6_000,
        effective_at_ms: 6_000,
        head: &add.0,
        further_heads: &[],
        cites: &places,
        trusted_through: &[],
        asserted_at_ms: 6_000,
    };
    let off = sign(&w.x, &evict_device(&w.x.pen, &off).expect("a removal")).await;
    w.put(&off, "the other device goes").await;
    let more = sign(&laptop, &further_voice(&off, &laptop.pen).expect("voice")).await;
    w.put(&more, "it agrees").await;
    let room = concluded_room(dir.as_ref(), &gid).await.expect("reads");
    let keys = room.keys_of().get(x).cloned().expect("their seat");
    assert_eq!(keys, BTreeSet::from([x.clone()]), "they are still in");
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
    ($($sqlite:ident, $postgres:ident, $body:path;)*) => {$(
        #[test]
        fn $sqlite() {
            big(|| async { Box::pin($body("sqlite::memory:")).await });
        }

        #[cfg(feature = "postgres")]
        #[test]
        fn $postgres() {
            big(|| async {
                let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                    eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                    return;
                };
                Box::pin($body(&dsn)).await;
                fresh_pg::drop_pg(&base, &name).await;
            });
        }
    )*};
}

both! {
    a_stranger_holds_up_no_reading_sqlite,
    a_stranger_holds_up_no_reading_postgres, a_stranger;
    a_former_member_holds_up_no_reading_sqlite,
    a_former_member_holds_up_no_reading_postgres, a_former_member;
    a_member_holds_up_no_reading_sqlite,
    a_member_holds_up_no_reading_postgres, a_member;
    a_members_row_that_waits_is_named_sqlite,
    a_members_row_that_waits_is_named_postgres, a_members_row_is_named;
    who_leaves_a_seat_taken_twice_is_given_nothing_more_sqlite,
    who_leaves_a_seat_taken_twice_is_given_nothing_more_postgres, who_leaves_a_seat_taken_twice;
}
