//! **What a word of a key, and what a stranger's row, can change in a room** (CC 2.4.1.1, CC 2.6.1.7,
//! CC 4.5.4; CIRISConstitution#335; v63.11.0). The scenes of an independent review before the
//! release: who tries to get a seat, a vote or a room's silence that way does not.
//!
//! A, B and C found the room, and A moderates it. P is a person with a second device, G an agent's
//! key and S a stranger.
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;
#[macro_use]
#[path = "common/unread_world.rs"]
mod uw;

use ciris_persist::ask::list_owed::list_owed_by_the_kernel;
use ciris_persist::ask::moderation::{new_report_names, roster_vote, VoteState};
use ciris_persist::ask::produce::{
    accept_invitation, config_set, content_row, counted_removal, counted_widening, evict_device,
    found_room, further_voice, key_record, occurrence, owner_binding, propose_member, resign,
    BindingScope, Change, ClaimScope, ConfigSet, ContentFacts, Eviction, Founder, Founding,
    GrantPlacement, GroupKind, KeyRecord, Occurrence, Pen, Proposal, ResignRefs, RoomVoice,
    VoiceEntries,
};
use ciris_persist::ask::rows::{held, load_row, Loaded};
use ciris_persist::ask::seats::{
    a_machines_first_records, concluded_room, counted_cites, group_id32, own_first_records,
    row_concluded, AskError,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, KEY_RECORD_FAMILY};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use uw::{
    ack_as, add_at, assert_proven, fresh, person, redraft, sign, with_also_cites, world, Person,
    World, DAY_MS, NOBODY, T0,
};

fn id(st: &[u8]) -> RowId {
    RowId::of_statement(st).expect("row id")
}

fn digests(rows: &[RowId]) -> Vec<[u8; 32]> {
    rows.iter().map(|r| r.0).collect()
}

/// A record that `p` signs of its own key, citing `cites`.
async fn record(p: &Person, ty: &str, at: u64, cites: &[[u8; 32]]) -> Vec<u8> {
    let d = key_record_draft(&p.key, &[ty], at, None, None).expect("a record");
    if cites.is_empty() {
        return sign(p, &d).await;
    }
    let d = redraft(&p.pen, &d, &p.pen.iss, "scores", KEY_RECORD_FAMILY, |m| {
        with_also_cites(m, cites);
    });
    sign(p, &d).await
}

fn change<'a>(
    w: &'a World,
    member: &'a str,
    head: &'a RowId,
    cites: &'a [[u8; 32]],
    at: u64,
) -> Change<'a> {
    Change {
        kind: GroupKind::Community,
        group: &w.group,
        member,
        head: &head.0,
        further_heads: &[],
        effective_at_ms: at,
        asserted_at_ms: at,
        voice: RoomVoice::Public,
        voice_entries: match cites {
            [] => VoiceEntries::NoneCited,
            some => VoiceEntries::Cite(some),
        },
    }
}

/// A further voice over the held row `row`, by the key of `who` in the name of `whom`.
async fn agrees(w: &World, row: &RowId, who: &Person, whom: &Person) {
    let dir = w.engine().federation_directory();
    let st = dir.edition2_voices(row).await.expect("read").remove(0);
    let pen = Pen {
        kid: who.pen.kid,
        iss: whom.pen.iss.clone(),
    };
    let more = further_voice(&st, &pen).expect("a voice");
    w.put(&sign(who, &more).await, "a further voice").await;
}

/// `by` put `member` out at `head`, naming `cites`: the removal.
async fn removes(
    w: &World,
    member: &Person,
    head: &RowId,
    cites: &[[u8; 32]],
    by: &[&Person],
    at: u64,
) -> RowId {
    let c = change(w, &member.pen.iss, head, cites, at);
    let d = counted_removal(&by[0].pen, &c, at, &[], None).expect("a removal");
    let row = w.put(&sign(by[0], &d).await, "a removal").await;
    for p in &by[1..] {
        agrees(w, &row, p, p).await;
    }
    row
}

/// `by` let `who` in at `head`, whose acceptance names `own`: the admission.
async fn lets_in(
    w: &World,
    by: &[&Person],
    who: &Person,
    own: &[[u8; 32]],
    head: &RowId,
    at: u64,
) -> RowId {
    let (kind, voice) = (GroupKind::Community, RoomVoice::Public);
    let ask = Proposal {
        kind,
        group: &w.group,
        head: &head.0,
        role: None,
        asserted_at_ms: at,
        expires_at_ms: at + DAY_MS,
        voice,
        voice_entries: VoiceEntries::NoneCited,
    };
    let ask = propose_member(&by[0].pen, &who.pen.iss, &ask).expect("a proposal");
    let ask = w.put(&sign(by[0], &ask).await, "a proposal").await;
    let yes = accept_invitation(&who.pen, kind, &w.group, &ask.0, None, &voice, own, at + 1);
    let yes = sign(who, &yes.expect("an acceptance")).await;
    let yes = w.put(&yes, "an acceptance").await;
    let c = change(w, &who.pen.iss, head, &[], at + 2);
    let lets = counted_widening(&by[0].pen, &c, &yes.0, None, at + 2).expect("an admission");
    let lets = w.put(&sign(by[0], &lets).await, "an admission").await;
    for p in &by[1..] {
        agrees(w, &lets, p, p).await;
    }
    lets
}

/// `p`'s own statement that puts `dev` on their list at `head`. No word of the key is named.
async fn add_of(w: &World, p: &Person, dev: &Person, head: &RowId, at: u64) -> Vec<u8> {
    let rec = key_record(&KeyRecord {
        key: &dev.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&p.pen.iss),
    });
    let rec = sign(dev, &rec.expect("a record")).await;
    let cites = [w.put(&rec, "a device's record").await.0];
    let add = Occurrence {
        cites: &cites,
        ..add_at(p, head, dev, at)
    };
    sign(p, &occurrence(&p.pen, &add).expect("an add")).await
}

/// `p` takes `dev` off their list at `head`, with that device's voice, and trusts `good`.
async fn takes_off(
    w: &World,
    p: &Person,
    dev: &Person,
    head: &RowId,
    good: &RowId,
    at: u64,
) -> RowId {
    let off = Eviction {
        placement: GrantPlacement::SelfScope,
        identity_key_id: &p.pen.iss,
        occurrence_key_id: &dev.pen.iss,
        author: None,
        for_key_id: None,
        revoked_at_ms: at,
        effective_at_ms: at,
        head: &head.0,
        further_heads: &[],
        cites: &[head.0],
        trusted_through: &[good.0],
        asserted_at_ms: at,
    };
    let st = sign(p, &evict_device(&p.pen, &off).expect("a removal")).await;
    let row = w.put(&st, "a removal of a device").await;
    agrees(w, &row, dev, p).await;
    row
}

/// `p` puts `dev` on their list at `head`, with their `others`.
async fn adds(
    w: &World,
    p: &Person,
    others: &[&Person],
    dev: &Person,
    head: &RowId,
    at: u64,
) -> RowId {
    let st = add_of(w, p, dev, head, at).await;
    let row = w.put(&st, "an add").await;
    for o in others {
        agrees(w, &row, o, p).await;
    }
    agrees(w, &row, dev, dev).await;
    row
}

/// A message in the room by the key of `who` in the name of `whom`.
async fn says(
    w: &World,
    who: &Person,
    whom: &Person,
    head: &RowId,
    prev: Option<&[u8; 32]>,
    at: u64,
) -> Vec<u8> {
    let pen = Pen {
        kid: who.pen.kid,
        iss: whom.pen.iss.clone(),
    };
    let words = Value::Map(vec![(Value::Text("n".into()), Value::Uint(at))]);
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &w.group,
        head: &head.0,
        prev,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: at,
    };
    let d = content_row(&pen, "chat:message:v1", &words, &facts).expect("a message");
    sign(who, &d.draft).await
}

/// Everything that the world's store holds, but `less`, goes to `to`.
async fn copies(w: &World, to: &Engine, less: &[u8]) {
    let dir = w.engine().federation_directory();
    for st in dir
        .edition2_statements_since(None, 1_000)
        .await
        .expect("all")
    {
        if st.bytes != less {
            to.put_edition2_statement(&st.bytes, None)
                .await
                .expect("kept");
        }
    }
}

/// An agent, its record and the binding of its owner A in the Commons, which it signed too.
async fn an_owned_agent(w: &World, dsn: &str) -> (Person, RowId, RowId) {
    let g = person(dsn).await;
    let rec = w
        .put(&record(&g, "agent", T0 - 10, &[]).await, "G's record")
        .await;
    let scopes = ["infra:serve".to_owned()];
    let at = BindingScope::Federation;
    let half = owner_binding(&w.ra.pen, &g.pen.iss, &scopes, &at, T0).expect("a binding");
    let binding = w.put(&sign(&w.ra, &half).await, "the owner's half").await;
    agrees(w, &binding, &g, &g).await;
    (g, rec, binding)
}

/// An agent that its owner has bound is seated by an acceptance that names its own record. (The
/// binding is its word that it is a node's, and such a key sits in no open room: nothing names it.)
async fn an_agent_with_an_owner(dsn: &str) {
    let w = world(dsn).await;
    let dir = w.engine().federation_directory();
    let (g, rec, _) = an_owned_agent(&w, dsn).await;
    let own = own_first_records(dir.as_ref(), &g.pen.iss).await;
    let own = own.expect("its records");
    assert_eq!(own, [rec.0]);
    let head = lets_in(&w, &[&w.ra, &w.rb], &g, &own, &w.head, T0 + 100).await;
    let concluded = row_concluded(dir.as_ref(), &head).await;
    assert!(matches!(concluded, Ok(true)), "{concluded:?}");
    let room = w.room().await.expect("the room");
    assert!(room.contains(&g.pen.iss), "two of three let it in");
}

/// A stranger bars no agent from a room by a record that cites the binding of its owner.
async fn a_stranger_bars_an_agent(dsn: &str) {
    let w = world(dsn).await;
    let dir = w.engine().federation_directory();
    let gid = group_id32(&w.group).expect("a group");
    let (g, rec, binding) = an_owned_agent(&w, dsn).await;
    let s = person(dsn).await;
    let of_s = record(&s, "agent", T0 + 5, &[binding.0]).await;
    let of_s = w.put(&of_s, "S's record cites G's binding").await;
    lets_in(&w, &[&s], &s, &[of_s.0], &w.head, T0 + 10).await; // by S alone: it seats nobody
    let names = counted_cites(dir.as_ref(), &gid, &[w.head]).await;
    let names = digests(&names.expect("what a counted row names").cites);
    let (a, b, x) = (&w.ra, &w.rb, &w.x);
    let h1 = w
        .invites_by_a_key(a, &[b], x, &names, &[w.head], T0 + 100)
        .await;
    lets_in(&w, &[a, b, x], &g, &[rec.0], &h1, T0 + 200).await;
    let room = w.room().await.expect("the room");
    assert!(room.contains(&g.pen.iss), "three of four let G in");
}

/// Whoever joined with a record of their own that waits, or that names one issued by another, is no
/// agent by a later word: what they decided stands.
async fn a_prepared_identity(dsn: &str) {
    for issued in [false, true] {
        let w = world(dsn).await;
        let (y, m, z) = (person(dsn).await, person(dsn).await, person(dsn).await);
        w.put(&y.record, "Y's record").await;
        let cited = if issued {
            let r = KeyRecord {
                key: &m.key,
                identity_types: &["user"],
                asserted_at_ms: 1,
                valid_until_ms: None,
                evidence: None,
                room: None,
                issuer: Some(&z.pen.iss),
            };
            let r = sign(&m, &key_record(&r).expect("a record")).await;
            w.put(&r, "M's key under another name").await.0
        } else {
            NOBODY
        };
        w.put(&record(&m, "user", 2, &[cited]).await, "M's own record")
            .await;
        let h1 = w.invites(&w.ra, &[&w.rb], &y, &[w.head], T0).await;
        let h2 = w.invites(&w.ra, &[&w.rb, &w.rc], &m, &[h1], T0 + 100).await;
        w.invites(&w.ra, &[&w.rb, &m], &w.x, &[h2], T0 + 200).await;
        let before = w.room().await.expect("the room");
        assert!(before.contains(&w.x.pen.iss), "three of five let X in");
        let word = record(&m, "agent", T0 + 300, &[]).await;
        w.put(&word, "one word of M's key").await;
        let after = w.room().await.expect("the room");
        assert_eq!(after, before, "issued {issued}");
    }
}

/// Nobody escapes the room's removal by an agent's word and an admission of their own key, where a
/// second device had decided who was in before. The others name what `counted_cites` tells them to.
async fn a_removal_over_a_second_devices_vote(dsn: &str) {
    for by_a_phone in [false, true] {
        let w = world(dsn).await;
        let dir = w.engine().federation_directory();
        let gid = group_id32(&w.group).expect("a group");
        let (a, b, c, x) = (&w.ra, &w.rb, &w.rc, &w.x);
        let p = &w.p.a;
        let h1 = w.invites(a, &[b], p, &[w.head], T0).await;
        let h2 = w.invites(a, &[b], x, &[h1], T0 + 100).await;
        agrees(&w, &h2, if by_a_phone { &w.p.b } else { p }, p).await; // three of four
        assert_eq!(w.room().await.expect("the room").len(), 5, "X is in");
        let word = record(c, "agent", T0 + 200, &[]).await;
        let word = w.put(&word, "C's word").await;
        let alone = lets_in(&w, &[c], c, &[word.0], &h2, T0 + 210).await;
        let s = person(dsn).await; // C's as well
        let of_s = record(&s, "agent", T0 + 220, &[alone.0]).await;
        let of_s = w.put(&of_s, "its record cites that admission").await;
        lets_in(&w, &[&s], &s, &[of_s.0], &h2, T0 + 230).await;
        let names = counted_cites(dir.as_ref(), &gid, &[h2]).await;
        let names = digests(&names.expect("what a counted row names").cites);
        removes(&w, c, &h2, &names, &[a, b, p, x], T0 + 300).await;
        let now = w.room().await.expect("the room");
        assert!(
            !now.contains(&c.pen.iss),
            "four of five put C out; X was let in by a phone: {by_a_phone}"
        );
    }
}

/// What a stranger accepts is named by no counted row, so what they kept from the others stops none.
/// Two stores.
async fn a_stranger_in_every_counted_row(dsn: &str) {
    let w = world(dsn).await;
    let dir = w.engine().federation_directory();
    let gid = group_id32(&w.group).expect("a group");
    let s = person(dsn).await;
    let value = Value::Map(vec![(Value::Text("n".into()), Value::Uint(1))]);
    let own = config_set(
        &s.pen,
        &ConfigSet {
            node: &s.pen.iss,
            key: "own",
            value: &value,
            scope: ClaimScope::SelfCollective,
            head: None,
            replaces: None,
            asserted_at_ms: T0,
        },
    );
    let own = sign(&s, &own.expect("a row at S's own self")).await;
    let of_s = record(&s, "agent", T0, &[id(&own).0]).await;
    let of_s = w.put(&of_s, "S's record").await;
    w.put(&own, "what it cites, given to this node alone").await;
    lets_in(&w, &[&s], &s, &[of_s.0], &w.head, T0 + 10).await;
    let names = counted_cites(dir.as_ref(), &gid, &[w.head]).await;
    let names = digests(&names.expect("what a counted row names").cites);
    let (a, b, x) = (&w.ra, &w.rb, &w.x);
    w.invites_by_a_key(a, &[b], x, &names, &[w.head], T0 + 100)
        .await;
    let here = w.room().await.expect("the room");
    assert!(here.contains(&x.pen.iss), "two of three let X in");
    let there = person("sqlite::memory:").await.engine;
    copies(&w, &there, &own).await;
    let there = there.federation_directory();
    let there = concluded_room(there.as_ref(), &gid).await;
    let there = there.expect("the room").roster().clone();
    assert_eq!(there, here, "at another member's node");
}

/// Nor does a founder's record that waits: the new room can be read.
async fn a_founders_record_with_a_gap(dsn: &str) {
    let (a, m) = (person(dsn).await, person(dsn).await);
    let put = async |st: &[u8]| {
        a.engine
            .put_edition2_statement(st, None)
            .await
            .expect("kept")
    };
    put(&a.record).await;
    put(&m.record).await;
    put(&record(&m, "agent", 5, &[NOBODY]).await).await;
    let dir = a.engine.federation_directory();
    let cites = a_machines_first_records(dir.as_ref(), &m.pen.iss).await;
    let cites = cites.expect("what a founding names");
    let founders = [&a, &m].map(|p| Founder {
        key: p.pen.iss.clone(),
        role: None,
    });
    let holder = [a.pen.iss.as_str()];
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "new",
            founders: &founders,
            duty_holders: &[("moderate", &holder)],
            consensus_protocol: "majority",
            founded_at_ms: 1_000,
            nonce: &fresh(),
            membership: None,
            cites: &cites,
            voice: None,
        },
    );
    let founded = founded.expect("a room");
    let st = sign(&a, &founded.draft).await;
    put(&st).await;
    put(&sign(&m, &further_voice(&st, &m.pen).expect("a voice")).await).await;
    let gid = group_id32(&founded.group).expect("a group");
    let room = concluded_room(dir.as_ref(), &gid)
        .await
        .map(|r| r.roster().len());
    assert!(matches!(room, Ok(2)), "both signed it: {room:?}");
}

/// A stranger's rows about a person's second device do not silence it.
async fn a_strangers_rows_about_a_phone(dsn: &str) {
    for touched in [false, true] {
        let w = world(dsn).await;
        let h1 = w.invites(&w.ra, &[&w.rb], &w.p.a, &[w.head], T0).await;
        let phone = &w.p.b;
        if touched {
            let s = person(dsn).await;
            w.put(&s.record, "a stranger").await;
            let scopes = ["infra:serve".to_owned()];
            let at = BindingScope::Federation;
            let half = owner_binding(&s.pen, &phone.pen.iss, &scopes, &at, T0 + 10);
            let half = sign(&s, &half.expect("a binding")).await;
            w.put(&half, "a binding that the phone never signed").await;
            let ask = Proposal {
                kind: GroupKind::Community,
                group: &w.group,
                head: &h1.0,
                role: None,
                asserted_at_ms: T0 + 20,
                expires_at_ms: T0 + DAY_MS,
                voice: RoomVoice::Public,
                voice_entries: VoiceEntries::NoneCited,
            };
            let ask = propose_member(&s.pen, &phone.pen.iss, &ask).expect("a proposal");
            w.put(&sign(&s, &ask).await, "an invitation of the phone")
                .await;
        }
        // `prev`: an earlier message that this node was not given, or dropped
        let said = says(&w, phone, &w.p.a, &h1, Some(&NOBODY), T0 + 100).await;
        let row = w.put(&said, "a message").await;
        let dir = w.engine().federation_directory();
        let read = load_row(dir.as_ref(), &row).await.expect("read");
        assert!(matches!(read, Loaded::Row(_)), "touched {touched}");
    }
}

/// A person stays when the agent on their list, which the room had put out, resigns once more.
async fn an_agent_leaves_twice(dsn: &str) {
    for by_a_phone in [false, true] {
        let w = world(dsn).await;
        let (a, b, c, p) = (&w.ra, &w.rb, &w.rc, &w.p.a);
        let (phone, g) = (person(dsn).await, person(dsn).await);
        adds(&w, b, &[], &phone, &id(&b.record), T0).await;
        adds(&w, p, &[&w.p.b], &g, &w.p.d1_add, T0 + 10).await;
        let h1 = w.invites(a, &[b], p, &[w.head], T0 + 100).await;
        let word = record(&g, "agent", T0 + 200, &[]).await;
        let word = [w.put(&word, "G's word").await.0];
        let h2 = w
            .invites_by_a_key(a, &[c], &g, &word, &[h1], T0 + 300)
            .await;
        agrees(&w, &h2, if by_a_phone { &phone } else { b }, b).await; // three of four
        let room = w.room().await.expect("the room");
        assert!(room.contains(&g.pen.iss), "G is in");
        let out = removes(&w, &g, &h2, &[], &[a], T0 + 400).await;
        let before = w.room().await.expect("the room");
        assert!(!before.contains(&g.pen.iss) && before.contains(&p.pen.iss));
        let from = ResignRefs::PublicRoom {
            head: &out.0,
            voice: None,
            cites: &[],
            trusted_through: &[],
        };
        let bye = resign(
            &g.pen,
            GroupKind::Community,
            &w.group,
            &from,
            None,
            T0 + 500,
        );
        let bye = sign(&g, &bye.expect("a resignation")).await;
        w.put(&bye, "G leaves").await;
        let after = w.room().await.expect("the room");
        assert_eq!(after, before, "P never left; by a phone: {by_a_phone}");
    }
}

/// Whether the node keeps this statement and reads it as no word of whom it names (CC 4.5.4).
async fn is_kept_and_nobodys(w: &World, statement: &[u8]) -> bool {
    let kept = w.engine().put_edition2_statement(statement, None).await;
    kept.expect("no row is refused for what another says");
    let dir = w.engine().federation_directory();
    let row = id(statement);
    let voices = dir.edition2_voices(&row).await.expect("its voices");
    assert_eq!(voices, [statement]);
    let read = load_row(dir.as_ref(), &row).await.expect("read");
    !matches!(read, Loaded::Row(_))
}

/// What an agent wrote as the person is not theirs, in whichever order the rows come: also where the
/// node had read the message before it held the agent's word, or a voice of its admission. Two
/// stores.
async fn a_statement_before_what_it_stands_on(dsn: &str) {
    let w = world(dsn).await;
    let p = &w.p.a;
    let g = person(dsn).await;
    adds(&w, p, &[&w.p.b], &g, &w.p.d1_add, T0 + 10).await;
    let h1 = w.invites(&w.ra, &[&w.rb], p, &[w.head], T0 + 100).await;
    let early = person("sqlite::memory:").await.engine;
    copies(&w, &early, &[]).await;
    let word = record(&g, "agent", T0 + 200, &[]).await;
    let named = [w.put(&word, "G's word").await.0];
    let others = [&w.rb, &w.rc];
    let h2 = w
        .invites_by_a_key(&w.ra, &others, &g, &named, &[h1], T0 + 300)
        .await;
    let said = says(&w, &g, p, &h2, None, T0 + 400).await;
    assert!(is_kept_and_nobodys(&w, &said).await, "here it comes after");
    let voices = w.engine().federation_directory().edition2_voices(&h2).await;
    let one = voices.expect("its voices").pop().expect("a voice");
    for (what, lacks) in [("all", &[][..]), ("G's word", &word), ("a voice", &one)] {
        let there = match what {
            "all" => &early,
            _ => &person("sqlite::memory:").await.engine,
        };
        if what != "all" {
            copies(&w, there, lacks).await;
        }
        let first = there.put_edition2_statement(&said, None).await;
        first.expect("there it comes before what it stands on");
        let dir = there.federation_directory();
        let row = id(&said);
        let read = async || {
            let read = held(dir.as_ref(), load_row(dir.as_ref(), &row)).await;
            matches!(read.expect("read"), Loaded::Row(_))
        };
        // G's word is there, and whether its admission counts is not decided: it waits
        let before = read().await;
        assert_eq!(before, what != "a voice", "before {what} came");
        copies(&w, there, &[]).await;
        assert!(!read().await, "one answer, in whichever order: {what}");
    }
}

/// Who left is out of the count also where their leaving names the head of their device list, as
/// every one did up to v63.10.1: the members are owed that list (CC 3.3.6.4). That holds where a
/// removal on it trusts rows that nobody else has. A leaving that stands on a row of the leaver's
/// own `self`, or on a setting, which goes whole when they withdraw it, is named by nothing, and
/// that is said.
async fn two_of_four_leave(dsn: &str) {
    for cites in [
        None,
        Some(ClaimScope::SelfCollective),
        Some(ClaimScope::Federation),
    ] {
        let w = world(dsn).await;
        let (a, b) = (&w.ra, &w.rb);
        let (c, d) = (&w.rc, &w.p.a);
        let phone = person(dsn).await;
        let c_list = adds(&w, c, &[], &phone, &id(&c.record), T0).await;
        let h1 = w.invites(a, &[b], d, &[w.head], T0 + 100).await;
        let value = Value::Map(vec![(Value::Text("n".into()), Value::Uint(1))]);
        let setting = |who: &Person, scope, at| {
            let set = ConfigSet {
                node: &who.pen.iss,
                key: "own",
                value: &value,
                scope,
                head: None,
                replaces: None,
                asserted_at_ms: at,
            };
            config_set(&who.pen, &set).expect("a setting")
        };
        // D takes their other device off and trusts a row of their own
        let good = sign(d, &setting(d, ClaimScope::SelfCollective, T0)).await;
        let good = w.put(&good, "a row that D trusts").await;
        let d_list = takes_off(&w, d, &w.p.b, &w.p.d1_add, &good, T0 + 110).await;
        let mut own = Vec::new();
        if let Some(scope) = cites {
            let st = sign(c, &setting(c, scope, T0)).await;
            own.push(w.put(&st, "a row of C's own").await.0);
        }
        let mut left = Vec::new();
        for (who, list, cites) in [(c, &c_list, &own[..]), (d, &d_list, &[])] {
            let refs = ResignRefs::PublicRoom {
                head: &h1.0,
                voice: Some(&list.0),
                cites,
                trusted_through: &[],
            };
            let (kind, at) = (GroupKind::Community, T0 + 200);
            let bye = resign(&who.pen, kind, &w.group, &refs, None, at);
            let bye = sign(who, &bye.expect("a resignation")).await;
            left.push(w.put(&bye, "one of them leaves").await);
        }
        let dir = w.engine().federation_directory();
        let gid = group_id32(&w.group).expect("a group");
        let names = counted_cites(dir.as_ref(), &gid, &[h1]).await;
        let names = names.expect("what a counted row names");
        let kept_back: Vec<RowId> = own.iter().map(|_| left[0]).collect();
        assert_eq!(names.left_out, kept_back, "{cites:?}");
        left.retain(|i| !kept_back.contains(i));
        left.sort_unstable();
        assert_eq!((&names.cites, &names.on_a_list), (&left, &left));
        let new = new_report_names(dir.as_ref(), &gid, &h1).await;
        assert_eq!(new.expect("what a new report names"), names);
        // two of the four are left, or two of three
        let cites = digests(&names.cites);
        w.invites_by_a_key(a, &[b], &w.x, &cites, &[h1], T0 + 300)
            .await;
        let room = w.room().await.expect("the room");
        assert!(room.contains(&w.x.pen.iss), "A and B let X in");
    }
}

/// A moderator puts out an agent that had been in the room before as a person, whatever the rows are
/// called by which the second of two votes for it counts: on a phone of B's that stands on their
/// list by a yes in a row of its own.
async fn a_phone_with_a_late_row(dsn: &str) {
    for late in [false, true] {
        let w = world(dsn).await;
        let (a, b, x) = (&w.ra, &w.rb, &w.x);
        let (phone, second) = (person(dsn).await, person(dsn).await);
        let list = adds(&w, b, &[], &phone, &id(&b.record), T0).await;
        let h1 = w.invites(a, &[b], x, &[w.head], T0 + 100).await;
        let h2 = removes(&w, x, &h1, &[], &[a, b], T0 + 200).await;
        // the add of the second phone: with an id behind all others, or before them
        let mut at = T0 + 210;
        let add = loop {
            let st = add_of(&w, b, &second, &list, at).await;
            let first = id(&st).0[0];
            if if late { first > 0xF0 } else { first < 0x10 } {
                break w.put(&st, "an add").await;
            }
            at += 1;
        };
        agrees(&w, &add, &second, &second).await;
        let dir = w.engine().federation_directory();
        let yes = roster_vote(
            dir.as_ref(),
            &phone.pen,
            VoteState::Assent,
            &b.pen.iss,
            &add.0,
            &b.pen.iss,
            None,
            at + 1,
        );
        let yes = sign(&phone, &yes.await.expect("a yes")).await;
        w.put(&yes, "the first phone's yes").await;
        let word = record(x, "agent", T0 + 20_000, &[]).await;
        let word = [w.put(&word, "X's word").await.0];
        let h3 = w
            .invites_by_a_key(a, &[], x, &word, &[h2], T0 + 20_100)
            .await;
        agrees(&w, &h3, &second, b).await;
        let room = w.room().await.expect("the room");
        assert!(room.contains(&x.pen.iss), "X is in again, as an agent");
        removes(&w, x, &h3, &[], &[a], T0 + 20_200).await;
        let room = w.room().await.expect("the room");
        assert!(!room.contains(&x.pen.iss), "A alone puts it out: {late}");
    }
}

/// A's own nodes are gone. What A's phone wrote in the room is read through A's list, and a member's
/// node gives what it holds of that to another member, and to their node (CC 3.3.6.4). It gives it
/// to nobody else: not to a stranger, nor to somebody who is invited and not in, who has it from
/// A's own nodes alone. When a member goes, they neither give nor get it.
async fn a_member_gives_the_list(dsn: &str) {
    let w = world(dsn).await;
    let (a, b, c) = (&w.ra, &w.rb, &w.rc);
    let (phone, stranger, node) = (person(dsn).await, person(dsn).await, person(dsn).await);
    w.put(&stranger.record, "a stranger's record").await;
    let of_the_node = record(&node, "node", 500, &[]).await;
    w.put(&of_the_node, "the record of C's node").await;
    let scopes = ["infra:serve".to_owned()];
    let at = BindingScope::Federation;
    let half = owner_binding(&c.pen, &node.pen.iss, &scopes, &at, 900).expect("a binding");
    let half = sign(c, &half).await;
    w.put(&half, "C binds their node").await;
    let whole = further_voice(&half, &node.pen).expect("a voice");
    w.put(&sign(&node, &whole).await, "the node agrees").await;
    let list = adds(&w, a, &[], &phone, &id(&a.record), T0).await;
    let dir = w.engine().federation_directory();
    let gives = |from: &Person, to: &Person| {
        let (from, to) = (from.pen.iss.clone(), to.pen.iss.clone());
        let (dir, of) = (dir.clone(), a.pen.iss.clone());
        async move {
            let owed = list_owed_by_the_kernel(dir.as_ref(), &of, &to, &from).await;
            owed.expect("it is told").owed
        }
    };
    assert_eq!(gives(b, c).await, [], "the phone has written nothing there");

    let said = says(&w, &phone, a, &w.head, None, T0 + 10).await;
    w.put(&said, "the phone writes as A").await;
    let owed = gives(a, c).await;
    assert!(owed.contains(&list), "{owed:?}");
    assert_eq!(gives(b, c).await, owed, "a member gives the same");
    assert_eq!(gives(b, &node).await, owed, "to a member's node too");
    assert_eq!(gives(&node, b).await, owed, "and such a node gives it");
    assert_eq!(gives(b, &stranger).await, []);
    assert_eq!(gives(&stranger, c).await, []);
    assert_eq!(gives(b, a).await, [], "A has it");

    // the phone invites X in A's name
    let ask = Proposal {
        kind: GroupKind::Community,
        group: &w.group,
        head: &w.head.0,
        role: None,
        asserted_at_ms: T0 + 20,
        expires_at_ms: T0 + 20 + DAY_MS,
        voice: RoomVoice::Public,
        voice_entries: VoiceEntries::NoneCited,
    };
    let pen = Pen {
        kid: phone.pen.kid,
        iss: a.pen.iss.clone(),
    };
    let ask = propose_member(&pen, &w.x.pen.iss, &ask).expect("a proposal");
    w.put(&sign(&phone, &ask).await, "X is invited").await;
    assert_eq!(gives(a, &w.x).await, owed, "the invited person is owed it");
    assert_eq!(gives(b, &w.x).await, [], "and not by a member");

    removes(&w, b, &w.head, &[], &[a, c], T0 + 100).await;
    for (from, to) in [(b, c), (c, b), (&node, b)] {
        assert_eq!(gives(from, to).await, [], "B is no member any more");
    }
    assert_eq!(gives(&node, c).await, owed);

    // What A's first key signs is read without the list, and a leaving that names it is not.
    let w = world(dsn).await;
    let (a, phone) = (&w.ra, person(dsn).await);
    let list = adds(&w, a, &[], &phone, &id(&a.record), T0).await;
    let dir = w.engine().federation_directory();
    for (voice, is_given) in [(None, false), (Some(&list.0), true)] {
        let refs = ResignRefs::PublicRoom {
            head: &w.head.0,
            voice,
            cites: &[],
            trusted_through: &[],
        };
        let (kind, at) = (GroupKind::Community, T0 + 10);
        let bye = resign(&a.pen, kind, &w.group, &refs, None, at).expect("a leaving");
        w.put(&sign(a, &bye).await, "A leaves").await;
        let (of, from, to) = (&a.pen.iss, &w.rb.pen.iss, &w.rc.pen.iss);
        let owed = list_owed_by_the_kernel(dir.as_ref(), of, to, from).await;
        let owed = owed.expect("it is told").owed;
        assert_eq!(owed.contains(&list), is_given, "{owed:?}");
        assert_eq!(owed.is_empty(), !is_given);
    }
}

/// An agent whose one record names a row that others may not hold is told so, before it takes a place
/// as what its key does not say.
async fn a_record_that_others_cannot_read(dsn: &str) {
    let w = world(dsn).await;
    let g = person(dsn).await;
    let of_g = record(&g, "agent", T0, &[w.head.0]).await;
    w.put(&of_g, "G's record").await;
    let dir = w.engine().federation_directory();
    let own = own_first_records(dir.as_ref(), &g.pen.iss).await;
    assert!(matches!(own, Err(AskError::UndecidedAt { .. })), "{own:?}");
}

/// Nor where its admission names no record of it, or a second device decided it.
async fn an_agent_writes_as_the_person(dsn: &str) {
    for (named, by_a_phone) in [(true, false), (false, false), (true, true)] {
        let w = world(dsn).await;
        let (a, b, c, p) = (&w.ra, &w.rb, &w.rc, &w.p.a);
        let (phone, g) = (person(dsn).await, person(dsn).await);
        adds(&w, b, &[], &phone, &id(&b.record), T0).await;
        adds(&w, p, &[&w.p.b], &g, &w.p.d1_add, T0 + 10).await;
        let h1 = w.invites(a, &[b], p, &[w.head], T0 + 100).await;
        let word = record(&g, "agent", T0 + 200, &[]).await;
        let word = [w.put(&word, "G's word").await.0];
        let cites = if named { &word[..] } else { &[] };
        let h2 = w
            .invites_by_a_key(a, &[c], &g, cites, &[h1], T0 + 300)
            .await;
        agrees(&w, &h2, if by_a_phone { &phone } else { b }, b).await; // three of four
        let room = w.room().await.expect("the room");
        assert!(room.contains(&g.pen.iss), "G is in");
        let said = says(&w, &g, p, &h2, None, T0 + 400).await;
        let what = format!("named {named}, by a phone {by_a_phone}");
        assert!(is_kept_and_nobodys(&w, &said).await, "{what}");
    }
}

/// One moderator's removal of an agent ends with that moderator's duty, unless another moderator
/// has signed a receipt of it (CC 4.5.13), with any of their devices. An agent on that other one's
/// list signs none for them.
async fn a_receipt_by_an_agents_key(dsn: &str) {
    for (what, n) in [("P", 0), ("a device of P's", 1), ("the agent", 2)] {
        let mut w = world(dsn).await;
        let g = person(dsn).await;
        adds(&w, &w.p.a, &[&w.p.b], &g, &w.p.d1_add, T0 + 10).await;
        let founders = [&w.ra, &w.rb, &w.p.a].map(|q| Founder {
            key: q.pen.iss.clone(),
            role: None,
        });
        let moderators = [w.ra.pen.iss.as_str(), w.p.a.pen.iss.as_str()];
        let founding = Founding {
            kind: GroupKind::Community,
            name: "two moderators",
            founders: &founders,
            duty_holders: &[("moderate", &moderators[..])],
            consensus_protocol: "majority",
            founded_at_ms: T0 + 20,
            nonce: &fresh(),
            membership: None,
            cites: &[],
            voice: None,
        };
        let room = found_room(&w.ra.pen, &founding).expect("a room");
        let first = sign(&w.ra, &room.draft).await;
        let head = w.put(&first, "the founding").await;
        for q in [&w.rb, &w.p.a] {
            let yes = further_voice(&first, &q.pen).expect("a voice");
            w.put(&sign(q, &yes).await, "a founder's voice").await;
        }
        (w.group, w.head) = (room.group, head);
        let (a, b, p, x) = (&w.ra, &w.rb, &w.p.a, &w.x);
        let mut head = w.head;
        for (agent, at) in [(&g, T0 + 200), (x, T0 + 300)] {
            let word = record(agent, "agent", at, &[]).await;
            let word = [w.put(&word, "the agent's word").await.0];
            head = w
                .invites_by_a_key(a, &[b], agent, &word, &[head], at + 10)
                .await;
        }
        let out = removes(&w, x, &head, &[], &[a], T0 + 400).await;
        let seated = w.room().await.expect("the room");
        assert!(seated.contains(&g.pen.iss) && !seated.contains(&x.pen.iss));
        let seen = ack_as(&w, [p, &w.p.b, &g][n], p, &[out.0], T0 + 450).await;
        w.put(&seen, "a receipt").await;
        assert_proven(w.engine(), &seen, what).await;
        let from = ResignRefs::PublicRoom {
            head: &out.0,
            voice: None,
            cites: &[],
            trusted_through: &[],
        };
        let bye = resign(
            &a.pen,
            GroupKind::Community,
            &w.group,
            &from,
            None,
            T0 + 500,
        );
        let bye = sign(a, &bye.expect("a resignation")).await;
        w.put(&bye, "A leaves").await;
        let after = w.room().await.expect("the room");
        assert!(!after.contains(&a.pen.iss) && after.contains(&p.pen.iss));
        let back = after.contains(&x.pen.iss);
        assert_eq!(back, n == 2, "a receipt by {what}");
    }
}

both!(
    sqlite_an_agents_receipt_keeps_nothing,
    postgres_an_agents_receipt_keeps_nothing,
    a_receipt_by_an_agents_key
);
both!(
    sqlite_an_owned_agent_is_seated,
    postgres_an_owned_agent_is_seated,
    an_agent_with_an_owner
);
both!(
    sqlite_a_stranger_does_not_bar_an_agent,
    postgres_a_stranger_does_not_bar_an_agent,
    a_stranger_bars_an_agent
);
both!(
    sqlite_a_record_that_waits_is_a_persons_too,
    postgres_a_record_that_waits_is_a_persons_too,
    a_prepared_identity
);
both!(
    sqlite_nobody_escapes_over_a_second_devices_vote,
    postgres_nobody_escapes_over_a_second_devices_vote,
    a_removal_over_a_second_devices_vote
);
both_alone!(
    sqlite_a_strangers_acceptance_stalls_no_counted_row,
    postgres_a_strangers_acceptance_stalls_no_counted_row,
    a_stranger_in_every_counted_row
);
both!(
    sqlite_a_founders_record_that_waits_stalls_no_room,
    postgres_a_founders_record_that_waits_stalls_no_room,
    a_founders_record_with_a_gap
);
both!(
    sqlite_a_strangers_rows_do_not_silence_a_phone,
    postgres_a_strangers_rows_do_not_silence_a_phone,
    a_strangers_rows_about_a_phone
);
both!(
    sqlite_the_person_stays_when_their_agent_leaves_twice,
    postgres_the_person_stays_when_their_agent_leaves_twice,
    an_agent_leaves_twice
);
both!(
    sqlite_who_left_by_an_older_release_is_out_of_the_count,
    postgres_who_left_by_an_older_release_is_out_of_the_count,
    two_of_four_leave
);
both!(
    sqlite_a_moderator_puts_out_an_agent_whatever_a_row_is_called,
    postgres_a_moderator_puts_out_an_agent_whatever_a_row_is_called,
    a_phone_with_a_late_row
);
both!(
    sqlite_an_agent_is_told_that_its_record_names_a_row,
    postgres_an_agent_is_told_that_its_record_names_a_row,
    a_record_that_others_cannot_read
);
both!(
    sqlite_a_member_gives_another_the_list_that_a_row_is_read_through,
    postgres_a_member_gives_another_the_list_that_a_row_is_read_through,
    a_member_gives_the_list
);
both_alone!(
    sqlite_an_agents_words_are_not_the_persons_in_any_order,
    postgres_an_agents_words_are_not_the_persons_in_any_order,
    a_statement_before_what_it_stands_on
);
both!(
    sqlite_an_agent_does_not_write_as_the_person,
    postgres_an_agent_does_not_write_as_the_person,
    an_agent_writes_as_the_person
);
