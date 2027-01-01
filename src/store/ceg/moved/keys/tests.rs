use std::collections::{BTreeMap, BTreeSet};

use ceg_store::types::Space;
use chrono::{DateTime, Utc};
use rusqlite::types::Value;

use super::super::both::{
    an_old_store, columns_without_a_fact, differ, facts_of, kept, lines_of, moved, set,
    takes_a_default_for,
};
use super::*;
use crate::ask::removal_ack::RemovalAckStore as _;
use crate::federation::edition2::accord_rescan::{FeedPosition, MAX_ACCORD_RESCAN_FEEDS};
use crate::federation::edition2::fold::FoldRecord;
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::projection::{KeyProjection, ProjectionSet, RevocationProjection};
use crate::federation::self_at_login::BindingProvenance;
use crate::federation::{FederationDirectory as _, TransportDestination};
use crate::store::moving::facts::Given;
use crate::store::sqlite::SqliteBackend;

use super::super::super::CegBackend;

fn hx(n: u8) -> String {
    hex::encode([n; 32])
}

/// A day, at a time of day with microseconds, so that a text keeps them.
fn at(day: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(1_790_000_000 + 86_400 * day, 123_456_000).expect("a time")
}

/// The first of the year 10000: a time that `to_rfc3339` writes with a sign and five digits.
fn far() -> DateTime<Utc> {
    DateTime::from_timestamp(253_402_300_800, 0).expect("a time")
}

fn key(n: u8, signer: u8) -> KeyProjection {
    KeyProjection {
        key_id: format!("key-{n}"),
        pubkey_ed25519_base64: format!("ed-{n}"),
        pubkey_ml_dsa_65_base64: format!("ml-{n}"),
        identity_type: "agent".into(),
        valid_from: at(0),
        // an end for the even ones
        valid_until: n.is_multiple_of(2).then(|| at(400)),
        registration_envelope: serde_json::Value::Null,
        original_content_hash: hex::encode([n; 32]),
        scrub_signature_classical: String::new(),
        scrub_key_id: format!("key-{signer}"),
        scrub_timestamp: at(1),
        persist_row_hash: hx(n),
        // evidence for the odd ones
        attestation_evidence: if n % 2 == 1 {
            serde_json::json!({ "hardware_class": "x", "chain": ["aa"] })
        } else {
            serde_json::Value::Null
        },
        record_row_id: [n; 32],
        kid: [n + 100; 32],
    }
}

fn revocation(n: u8, subject: u8, effective: DateTime<Utc>) -> RevocationProjection {
    RevocationProjection {
        revocation_id: hx(n),
        revoked_key_id: format!("key-{subject}"),
        revoking_key_id: "key-1".into(),
        reason: n.is_multiple_of(2).then(|| "a reason".into()),
        revoked_at: at(2),
        effective_at: effective,
        revoked_after: (n % 2 == 1).then_some(effective),
        revocation_envelope: serde_json::json!({ "n": n }),
        original_content_hash: hex::encode([n; 32]),
        scrub_signature_classical: format!("signature {n}"),
        scrub_key_id: "key-1".into(),
        scrub_timestamp: at(3),
        persist_row_hash: hx(n),
        revoked_key_sha256_ed25519_raw: hx(subject),
    }
}

#[allow(clippy::too_many_arguments)]
fn route(
    occurrence: &str,
    kind: &str,
    epoch: u64,
    asserted: i64,
    last_seen: Option<i64>,
    transport: bool,
    advisory: bool,
    retired: Option<i64>,
) -> TransportDestination {
    TransportDestination {
        occurrence_key_id: occurrence.into(),
        transport_kind: kind.into(),
        destination: format!("to {occurrence} {kind} {epoch}"),
        asserted_at: at(asserted),
        last_seen_at: last_seen.map(at),
        transport_ed25519_pubkey_base64: transport.then(|| "transport ed".into()),
        transport_x25519_pubkey_base64: transport.then(|| "transport x".into()),
        binding_provenance: if advisory {
            BindingProvenance::Advisory
        } else {
            BindingProvenance::Rooted
        },
        epoch,
        retired_at: retired.map(at),
    }
}

fn fold(n: u8, slot: &str, held: Option<(&str, &str)>, reads: &[&str]) -> FoldRecord {
    FoldRecord {
        row_id: RowId([n; 32]),
        family: format!("family {n}"),
        tier: "federation".into(),
        replicated: n.is_multiple_of(2),
        plane: "plane".into(),
        slot: slot.into(),
        held: held.map(|(r, d)| (r.to_owned(), d.to_owned())),
        reads: reads.iter().map(|r| (*r).to_owned()).collect(),
    }
}

fn feed(plane: &str, peer: &str, position: &str) -> FeedPosition {
    FeedPosition {
        plane: plane.into(),
        peer: peer.into(),
        position: position.into(),
    }
}

/// What SQLite's own doors and the new store's own doors are both called with, so that the two can be compared. In every table at least two lines, and every column that
/// may be empty set in one and empty in another.
macro_rules! the_calls {
    ($d:expr) => {{
        let d = &$d;
        // key 1 signs itself, 2 to 4 are signed by it; key 2 is then changed, so that it has the time of its last change
        let keys = (1..=4).map(|n| key(n, 1)).collect();
        let revocations = vec![
            revocation(1, 2, at(10)),
            revocation(2, 2, at(5)),
            // two of one subject and one instant: they keep their order
            revocation(3, 3, at(7)),
            revocation(4, 3, at(7)),
        ];
        let first = ProjectionSet { keys, revocations };
        d.upsert_edition2_key_projection(&first).await.expect("keys");
        let mut changed = key(2, 1);
        changed.identity_type = "agent,user".into();
        let again = ProjectionSet {
            keys: vec![changed],
            ..Default::default()
        };
        d.upsert_edition2_key_projection(&again).await.expect("a key again");
        // a time after the year 9999, which SQLite writes and cannot read back
        let ahead = ProjectionSet {
            revocations: vec![revocation(5, 5, far()), revocation(6, 5, at(1))],
            ..Default::default()
        };
        d.upsert_edition2_key_projection(&ahead).await.expect("far ahead");

        let seen: [(&str, Option<&str>, Option<&str>, i64); 5] = [
            ("peer-a", Some("ml-a"), Some("agent"), 3),
            ("peer-b", None, None, 1),
            // one instant with peer-a: they keep the order in which they came
            ("peer-c", None, Some("user"), 3),
            // a key that is held: the list does not show it
            ("key-1", None, None, 2),
            // again, with the other half now
            ("peer-b", Some("ml-b"), None, 4),
        ];
        for (id, pqc, claimed, day) in seen {
            let key = format!("ed-{id}");
            d.record_announced_peer(id, &key, pqc, claimed, at(day))
                .await
                .expect("a peer");
        }

        for r in [
            route("node-1", "tcp", 0, 1, Some(2), true, false, None),
            route("node-1", "udp", 1, 1, None, false, true, Some(3)),
            route("node-2", "tcp", 0, 2, None, false, false, None),
            // takes the place of the first, and keeps its number
            route("node-1", "tcp", 1, 5, Some(6), true, false, None),
        ] {
            d.put_transport_destination(&r).await.expect("a route");
        }

        d.set_active_halt("accord-a", "halt-a", Some("{\"fuse\":1}")).await.expect("a halt");
        d.set_active_halt("accord-b", "halt-b", None).await.expect("a halt");
        // no halt's id, and a latch
        d.set_active_halt("accord-c", "", Some("{\"fuse\":2}")).await.expect("a halt");
        // the same halt again keeps the time of its receipt
        d.set_active_halt("accord-a", "halt-a", Some("{\"fuse\":3}")).await.expect("a halt");
        d.set_active_halt("accord-d", "halt-d", None).await.expect("a halt");
        d.clear_active_halt("accord-d", "halt-d").await.expect("ended");

        d.removal_ack_put(&RowId([7; 32]), 1000).await.expect("an answer");
        d.removal_ack_put(&RowId([8; 32]), 2000).await.expect("an answer");
        // the first answer stays
        d.removal_ack_put(&RowId([7; 32]), 3000).await.expect("an answer");

        let own = |n: u8| format!("row:{}", hx(n));
        d.put_fold_record(&fold(1, "slot-a", None, &[&own(1), "key:key-1"])).await.expect("a fold");
        d.put_fold_record(&fold(2, "slot-a", Some(("reason-x", "detail-x")), &[&own(2)])).await.expect("a fold");
        d.put_fold_record(&fold(3, "slot-b", Some(("reason-y", "")), &[])).await.expect("a fold");

        d.note_accord_skip(&feed("statements", "peer-b", "p2"), 20).await.expect("a skip");
        d.note_accord_skip(&feed("statements", "peer-a", "p1"), 10).await.expect("a skip");
        // a later skip of the same feed: the first stays
        d.note_accord_skip(&feed("statements", "peer-a", "p9"), 30).await.expect("a skip");
        d.note_accord_skip(&feed("blocks", "peer-a", "q1"), 40).await.expect("a skip");
    }};
}

/// A store of SQLite's doors alone.
async fn with_the_calls() -> SqliteBackend {
    let d = an_old_store().await;
    the_calls!(d);
    d
}

/// Every read of this part. A macro, for the two stores are two types with one set of calls.
macro_rules! answers {
    ($d:expr) => {{
        let d = &$d;
        let mut all: Vec<String> = vec![];
        // subject 5 has a time that cannot be read back: its answer is the time of the read, and is asked apart
        for n in [1, 2, 3, 4, 9] {
            all.push(format!("{:?}", d.lookup_public_key(&format!("key-{n}")).await));
            all.push(format!("{:?}", d.revocations_for_subject(&hx(n)).await));
        }
        all.push(format!("{:?}", d.list_announced_peers().await));
        for accord in ["accord-a", "accord-b", "accord-c", "accord-d", "accord-none"] {
            all.push(format!("{:?}", d.get_active_halt(accord).await));
            all.push(format!("{:?}", d.get_halt_latch(accord).await));
        }
        let acks = [RowId([7; 32]), RowId([8; 32]), RowId([9; 32])];
        all.push(format!("{:?}", d.removal_acks_among(&acks).await));
        for n in 1..=4 {
            all.push(format!("{:?}", d.fold_held(&RowId([n; 32])).await));
            all.push(format!("{:?}", d.fold_state(&RowId([n; 32])).await));
        }
        all.push(format!("{:?}", d.fold_held_page(None, 99).await));
        all.push(format!("{:?}", d.fold_held_page(Some(&RowId([2; 32])), 99).await));
        for slot in ["slot-a", "slot-b", "slot-none"] {
            all.push(format!("{:?}", d.fold_slot_rows(slot).await));
            all.push(format!("{:?}", d.fold_slot_held(slot).await));
        }
        all.push(format!("{:?}", d.accord_skips().await));
        for identity in [None, Some("id-a"), Some("id-b"), Some("nobody")] {
            all.push(format!("{:?}", d.list_open_edition2_roster_proposals(identity).await));
        }
        for identity in ["id-a", "id-b", "nobody"] {
            all.push(format!("{:?}", d.list_settled_edition2_roster_proposals(identity).await));
        }
        all
    }};
}

/// The same calls on a store, and the order of the ids of the revocations of subject 5, which have a time after the year 9999.
macro_rules! the_far_ones {
    ($d:expr) => {{
        let found = $d.revocations_for_subject(&hx(5)).await.expect("a list");
        found
            .into_iter()
            .map(|r| r.revocation_id)
            .collect::<Vec<_>>()
    }};
}

/// SQLite's doors write the calls, and by hand what no door writes: places in the order of serving far ahead, a receipt of each kind.
async fn the_old_store() -> SqliteBackend {
    let d = an_old_store().await;
    fill(&d).await;
    d
}

/// The same in a store that is there, with the lines of the other parts.
pub(in crate::store::ceg) async fn fill(d: &SqliteBackend) {
    the_calls!(d);
    let text = |s: &str| Value::Text(s.to_owned());
    // the later of `admitted_at` and `mutated_at` is the place of the keys, whichever it is
    for sql in [
        "UPDATE federation_keys SET admitted_at = '2998-01-01T00:00:00+00:00' WHERE key_id = 'key-3'",
        "UPDATE federation_keys SET mutated_at = '2999-01-01T00:00:00+00:00' WHERE key_id = 'key-2'",
        "UPDATE federation_revocations SET admitted_at = '2999-01-01T00:00:00+00:00' WHERE revocation_id = (SELECT min(revocation_id) FROM federation_revocations)",
        "UPDATE transport_destinations SET admitted_at = '2999-01-01T00:00:00+00:00' WHERE occurrence_key_id = 'node-2'",
        "UPDATE accord_active_halt SET set_at = '2999-01-01T00:00:00+00:00' WHERE family_key_id = 'accord-b'",
    ] {
        assert_eq!(set(d, sql, &[]), 1, "{sql}");
    }
    // receipts of roster proposals: no door of SQLite writes one in a test but the bind of an occurrence. Two open ones of one instant, two settled of one instant,
    // and one that SQLite's own door settles
    let receipt = "INSERT INTO ceg_roster_proposals (row_id, identity_key_id, received_at, settled_at, outcome) VALUES (?1, ?2, ?3, ?4, ?5)";
    let t = |day| proposal_time(at(day));
    let rows = [
        (11, "id-a", t(1), None, None),
        (12, "id-b", t(1), None, None),
        (13, "id-a", t(0), Some(t(5)), Some("lands_quorum")),
        (14, "id-a", t(2), None, None),
        (15, "id-a", t(3), Some(t(5)), Some("lands_lone")),
    ];
    for (n, identity, received, settled, outcome) in rows {
        let values = [
            text(&hx(n)),
            text(identity),
            text(&received),
            settled.map_or(Value::Null, |s: String| Value::Text(s)),
            outcome.map_or(Value::Null, text),
        ];
        assert_eq!(set(d, receipt, &values), 1);
    }
    d.settle_edition2_roster_proposal(&hx(14), "withdrawn", at(6))
        .await
        .expect("settled");
}

const ALL: &[&str] = &[
    "ceg_fold_reads",
    "ceg_fold_state",
    "federation_keys",
    "federation_revocations",
    "accord_active_halt",
    "local_removal_acks",
    "announced_peers",
    "transport_destinations",
    "ceg_accord_rescan",
    "ceg_roster_proposals",
];

/// Every table of this part has a `Table`, and no other.
#[test]
fn every_table_of_the_part_is_there() {
    let names: BTreeSet<_> = TABLES.iter().map(|t| t.name).collect();
    assert_eq!(names, ALL.iter().copied().collect());
}

/// The moved facts give the answers of SQLite, in every read of the part, and each space has facts.
#[tokio::test]
async fn the_moved_facts_answer_as_sqlite() {
    let (old, given) = (the_old_store().await, Given::default());
    let facts = facts_of(&old, TABLES, &given);
    let spaces: BTreeSet<Space> = facts.keys().map(|(space, _)| *space).collect();
    let wanted = [
        FOLD,
        KEYS,
        REVOCATIONS,
        HALTS,
        REMOVAL_ACKS,
        PEERS,
        ROUTES,
        ACCORD_RESCAN,
        ROSTER_PROPOSALS,
    ];
    assert_eq!(spaces, wanted.into_iter().collect());
    let new = moved(&old, TABLES, &given).await;
    let (was, is) = (answers!(old), answers!(new));
    assert!(was.len() > 40 && was.len() == is.len());
    for (n, (was, is)) in was.iter().zip(&is).enumerate() {
        assert_eq!(was, is, "answer {n}");
        assert!(!was.starts_with("Err"), "answer {n}: {was}");
    }
    // the revocations with a time after the year 9999 stand in the same order, whatever the time of the read says of them
    let (there, here) = (the_far_ones!(old), the_far_ones!(new));
    assert_eq!(there, here);
    assert_eq!(there.len(), 2);
}

/// Some of the answers say something: two of one instant keep their order in both stores, and a halt of a lapsed id is only its latch.
#[tokio::test]
async fn the_edges_are_in_the_answers() {
    let (old, given) = (the_old_store().await, Given::default());
    let new = moved(&old, TABLES, &given).await;
    // peers: a and c of one instant, a first, b newest of all
    let peers = new.list_announced_peers().await.expect("peers");
    let names: Vec<_> = peers.iter().map(|p| p.key_id.as_str()).collect();
    assert_eq!(names, ["peer-b", "peer-a", "peer-c"]);
    assert_eq!(peers[1].last_seen_at, peers[2].last_seen_at);
    assert_eq!(peers[0].announce_count, 2);
    // revocations of subject 3: one instant, in the order of arrival
    let both = new.revocations_for_subject(&hx(3)).await.expect("two");
    let ids: Vec<_> = both.iter().map(|r| r.revocation_id.as_str()).collect();
    assert_eq!(ids, [hx(3), hx(4)]);
    assert_eq!(both[0].effective_at, both[1].effective_at);
    // a halt without its id is not a halt, and its latch is there
    assert_eq!(new.get_active_halt("accord-c").await.expect("read"), None);
    let latch = new.get_halt_latch("accord-c").await.expect("read");
    assert_eq!(latch.as_deref(), Some("{\"fuse\":2}"));
    // no latch
    assert_eq!(new.get_halt_latch("accord-b").await.expect("read"), None);
    assert!(new
        .get_active_halt("accord-b")
        .await
        .expect("read")
        .is_some());
    // the first skip of a feed stays
    let skips = new.accord_skips().await.expect("skips");
    let first: Vec<_> = skips
        .iter()
        .map(|s| (s.plane.as_str(), s.peer.as_str(), s.from_position.as_str()))
        .collect();
    assert_eq!(
        first,
        [
            ("blocks", "peer-a", "q1"),
            ("statements", "peer-a", "p1"),
            ("statements", "peer-b", "p2")
        ]
    );
}

/// The next write after the move comes behind all others: in the order of serving of keys, revocations and routes, and in the number of notes of peers and routes.
#[tokio::test]
async fn the_next_write_comes_behind_all_others() {
    let (old, given) = (the_old_store().await, Given::default());
    let new = moved(&old, TABLES, &given).await;
    let floor = DateTime::parse_from_rfc3339("2999-01-01T00:00:00+00:00")
        .expect("a time")
        .to_utc();
    let more = ProjectionSet {
        keys: vec![key(7, 1)],
        revocations: vec![revocation(9, 3, at(20))],
    };
    new.upsert_edition2_key_projection(&more)
        .await
        .expect("more");
    let r = route("node-9", "tcp", 0, 5, None, false, false, None);
    new.put_transport_destination(&r).await.expect("a route");
    let peer = new.record_announced_peer("peer-z", "ed-z", None, None, at(9));
    peer.await.expect("a peer");
    new.set_active_halt("accord-b", "halt-b2", None)
        .await
        .expect("a halt");
    let is = kept(&new, &[KEYS, REVOCATIONS, ROUTES, PEERS, HALTS]).await;
    let of = |space: Space, key: Vec<u8>| -> serde_json::Value {
        serde_json::from_slice(&is[&(space, key)]).expect("JSON")
    };
    let time = |v: &serde_json::Value, field: &str| {
        let said = v[field].as_str().expect("a text");
        DateTime::parse_from_rfc3339(said).expect("a time").to_utc()
    };
    let new_key = of(KEYS, hash("key-7").to_vec());
    assert!(time(&new_key, "admitted_at") > floor);
    let subject = [3; 32];
    let revoked = of(REVOCATIONS, [&subject[..], &hash(&hx(9))].concat());
    assert!(time(&revoked, "admitted_at") > floor);
    // two of this subject came before it
    assert_eq!(revoked["place"], 2);
    let route = of(ROUTES, route_key("node-9", "tcp"));
    assert!(time(&route, "admitted_at") > floor);
    // three routes came before it
    assert_eq!(route["number"], 4);
    let peer = of(PEERS, hash("peer-z").to_vec());
    assert_eq!(peer["number"], 5);
    let last: u64 = serde_json::from_slice(&is[&(PEERS, LAST_NUMBER.to_vec())]).expect("a number");
    assert_eq!(last, 5);
    let halt = of(HALTS, hash("accord-b").to_vec());
    assert!(halt["written"].as_i64().expect("a number") > floor.timestamp_micros());
}

/// A place in the order of serving that SQLite does not hold as a time is carried as it is, so that both stores say the same of a time after the year 9999.
#[tokio::test]
async fn a_time_after_the_year_9999_moves_with_its_text() {
    let (old, given) = (with_the_calls().await, Given::default());
    let facts = facts_of(&old, TABLES, &given);
    let subject = [5; 32];
    let value = &facts[&(REVOCATIONS, [&subject[..], &hash(&hx(5))].concat())];
    let revoked: Revoked = serde_json::from_slice(value).expect("a revocation");
    assert_eq!(revoked.effective_at, far().to_rfc3339());
    assert!(revoked.effective_at.starts_with("+10000-"));
    assert_eq!(revoked.revoked_after.as_deref(), Some(&*far().to_rfc3339()));
    // read the way that SQLite's text is read, it is no time, so no time of the read in a fact
    assert_eq!(read_time(&revoked.effective_at), Some(far()));
    assert_eq!(read_time("+1000-01-01T00:00:00+00:00"), None);
    assert_eq!(read_time("+x0000-01-01T00:00:00+00:00"), None);
    assert_eq!(read_time("10000-01-01T00:00:00+00:00"), None);
    assert_eq!(read_time("soon"), None);
}

/// The record of a halt is moved as it is: the text of the latch with its own spacing, `set_at` as it was, the number of the copy that is the time of `set_at`.
/// A time that does not read is damage of its own line. The place behind which the next one comes is that of the others.
#[tokio::test]
async fn a_damaged_time_takes_the_place_of_no_other() {
    for (table, time) in [
        ("federation_keys", "admitted_at"),
        ("federation_keys", "mutated_at"),
        ("federation_revocations", "admitted_at"),
        ("transport_destinations", "admitted_at"),
    ] {
        let old = the_old_store().await;
        let place = |old: &SqliteBackend| {
            let of = TABLES
                .iter()
                .find(|t| t.name == table && t.select.contains("MAX("));
            lines_of(
                &old.conn_handle().lock(),
                of.expect(table),
                &Given::default(),
            )
        };
        let first = format!("SELECT {time} FROM {table} ORDER BY {time} LIMIT 1");
        let first: Option<String> = old
            .conn_handle()
            .lock()
            .query_row(&first, [], |r| r.get(0))
            .expect(table);
        let before = place(&old);
        assert!(before.len() == 1 && before[0].1.is_ok(), "{table}");
        // the one that is not the last, so that the last place stays
        let hurt = format!("UPDATE {table} SET {time} = 'zzz' WHERE {time} IS ?1");
        assert!(
            set(&old, &hurt, &[first.map_or(Value::Null, Value::Text)]) > 0,
            "{table} {time}"
        );
        assert_eq!(place(&old), before, "{table} {time}");
        // and where no time reads there is none
        set(
            &old,
            &format!("UPDATE {table} SET admitted_at = 'zzz'"),
            &[],
        );
        assert_eq!(place(&old), [], "{table} {time}");
    }
}

#[tokio::test]
async fn a_halt_moves_as_it_is() {
    let (old, given) = (an_old_store().await, Given::default());
    let latch = "{ \"fuse\" :  7,\"b\":[1, 2] }";
    let text = |s: &str| Value::Text(s.to_owned());
    let insert = "INSERT INTO accord_active_halt (family_key_id, active_halt_id, set_at, latch_json) VALUES (?1, ?2, ?3, ?4)";
    let at_text = "2026-01-02T03:04:05.123456+00:00";
    for values in [
        // no halt's id and a latch: it moves, or a halt that lapsed stands again
        [text("accord-x"), text(""), text(at_text), text(latch)],
        // no latch, and a set_at that is no time
        [
            text("accord-y"),
            text("halt-y"),
            text("whenever"),
            Value::Null,
        ],
    ] {
        assert_eq!(set(&old, insert, &values), 1);
    }
    let facts = facts_of(&old, TABLES, &given);
    assert_eq!(facts.len(), 4, "two copies of two lines");
    let both = |accord: &str| {
        let keys = halt_keys(accord);
        assert_eq!(
            facts[&(HALTS, keys[0].clone())],
            facts[&(HALTS, keys[1].clone())]
        );
        serde_json::from_slice::<Halt>(&facts[&(HALTS, keys[0].clone())]).expect("a halt")
    };
    let x = both("accord-x");
    assert_eq!(x.latch.as_deref(), Some(latch));
    assert_eq!(x.halt, "");
    assert_eq!(x.set_at, at_text);
    let micros = DateTime::parse_from_rfc3339(at_text)
        .expect("a time")
        .timestamp_micros();
    assert_eq!(x.written, micros);
    let y = both("accord-y");
    assert_eq!(
        (y.latch, y.set_at.as_str(), y.written),
        (None, "whenever", 0)
    );
    // the same bytes at every run
    assert_eq!(facts, facts_of(&old, TABLES, &given));
    let new = moved(&old, TABLES, &given).await;
    assert_eq!(
        new.get_halt_latch("accord-x")
            .await
            .expect("read")
            .as_deref(),
        Some(latch)
    );
    assert_eq!(new.get_active_halt("accord-x").await.expect("read"), None);
    assert!(new
        .get_active_halt("accord-y")
        .await
        .expect("read")
        .is_some());
}

/// The facts equal those that the new store's own doors write for the same calls. **Not equal, because the clock or a counter gives them:** `admitted_at` and `mutated_at` of keys
/// and revocations, `admitted_at` of routes, the newest place of each of the three (a time of the call), `set_at` and `written` of a halt, `since_us` of a held fold. Of those
/// it is asked that both have one. And for the same reason not looked at: the receipts of roster proposals, which no door of the new store writes.
#[tokio::test]
async fn the_facts_are_those_that_the_doors_write() {
    const OF: &[Space] = &[
        FOLD,
        KEYS,
        REVOCATIONS,
        HALTS,
        REMOVAL_ACKS,
        PEERS,
        ROUTES,
        ACCORD_RESCAN,
    ];
    let blur = |space: Space, key: &[u8], value: &[u8]| -> serde_json::Value {
        let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(value) else {
            // the subject, under the hash of a revocation's id
            return serde_json::Value::String(hex::encode(value));
        };
        if key == LAST_PLACE && [KEYS, REVOCATIONS, ROUTES].contains(&space) {
            return serde_json::Value::String("a place".into());
        }
        let clock: &[&str] = match space {
            KEYS => &["admitted_at", "mutated_at"],
            REVOCATIONS | ROUTES => &["admitted_at"],
            HALTS => &["set_at", "written"],
            _ => &[],
        };
        if let Some(o) = v.as_object_mut() {
            for field in clock {
                if let Some(x) = o.get_mut(*field) {
                    *x = serde_json::Value::Bool(!x.is_null());
                }
            }
            if let Some(h) = o.get_mut("held").and_then(|h| h.as_object_mut()) {
                h.insert("since_us".into(), serde_json::Value::Bool(true));
            }
        }
        v
    };
    let (old, given) = (with_the_calls().await, Given::default());
    let own = CegBackend::open_in_memory().await.expect("open");
    the_calls!(own);
    let is = kept(&own, OF).await;
    let was: BTreeMap<_, _> = facts_of(&old, TABLES, &given)
        .into_iter()
        .filter(|((space, _), _)| OF.contains(space))
        .collect();
    assert!(was.len() > 40, "{}", was.len());
    let keys = |m: &BTreeMap<(Space, Vec<u8>), Vec<u8>>| m.keys().cloned().collect::<Vec<_>>();
    assert_eq!(keys(&is), keys(&was), "the same keys");
    let all = |m: &BTreeMap<(Space, Vec<u8>), Vec<u8>>| -> BTreeMap<_, _> {
        m.iter()
            .map(|((s, k), v)| ((*s, k.clone()), blur(*s, k, v)))
            .collect()
    };
    let (theirs, ours) = (all(&is), all(&was));
    let wrong: Vec<_> = theirs.iter().filter(|(k, v)| ours[*k] != **v).collect();
    assert!(wrong.is_empty(), "{wrong:?}; {:?}", differ(&is, &was));
    // the bytes that have no clock in them are the same bytes: a REMOVAL_ACKS, a PEERS, an ACCORD_RESCAN fact
    for ((space, key), value) in &was {
        if [REMOVAL_ACKS, ACCORD_RESCAN].contains(space) {
            assert_eq!(&is[&(*space, key.clone())], value);
        }
    }
}

/// No text of anybody is in a key that the part writes: they are ids and hashes.
#[tokio::test]
async fn no_text_of_anybody_is_in_a_key() {
    let (old, given) = (the_old_store().await, Given::default());
    let texts = [
        "key-",
        "peer-",
        "accord-",
        "statements",
        "blocks",
        "node-",
        "halt-",
        "id-a",
        "id-b",
        "family",
    ];
    for ((space, key), _) in facts_of(&old, TABLES, &given) {
        for text in texts {
            let there = key.windows(text.len()).any(|w| w == text.as_bytes());
            assert!(
                !there,
                "{}: {text} in a key",
                crate::store::ceg::spaces::name_of(space)
            );
        }
    }
}

fn left_out(table: &str) -> BTreeSet<String> {
    let all = LEFT_OUT.iter().filter(|(t, ..)| *t == table);
    all.map(|(_, column, _)| (*column).to_owned()).collect()
}

/// Every column counts, or is in the list with its reason, and none takes a default.
#[tokio::test]
async fn every_column_counts() {
    let (old, given) = (the_old_store().await, Given::default());
    for table in ALL {
        let without = columns_without_a_fact(&old, table, TABLES, &given);
        assert_eq!(without, left_out(table), "{table}");
        let defaults = takes_a_default_for(&old, table, TABLES, &given);
        assert!(defaults.is_empty(), "{table}: {defaults:?}");
    }
    // a column that is in the list is in a table
    for (table, _, why) in LEFT_OUT {
        assert!(ALL.contains(table) && !why.is_empty(), "{table}");
    }
}

/// A line that does not read is an error that names the column, and a text that has a form is one when it is wrong.
#[tokio::test]
async fn what_does_not_read_is_an_error() {
    // the table, the column that is set, what it is set to, which lines, the column that the error names
    type Case = (
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
    );
    let cases: &[Case] = &[
        ("ceg_fold_state", "replicated", "'2'", "1", "replicated"),
        (
            "ceg_fold_state",
            "detail",
            "NULL",
            "reason IS NOT NULL",
            "detail",
        ),
        (
            "ceg_fold_state",
            "since_us",
            "NULL",
            "reason IS NOT NULL",
            "since_us",
        ),
        (
            "ceg_fold_state",
            "reason",
            "NULL",
            "reason IS NOT NULL",
            "detail",
        ),
        // a read of a row that has no line
        ("ceg_fold_reads", "row_id", "zeroblob(32)", "1", "row_id"),
        (
            "federation_keys",
            "valid_from",
            "'yesterday'",
            "1",
            "valid_from",
        ),
        ("federation_keys", "valid_until", "'x'", "1", "valid_until"),
        (
            "federation_keys",
            "scrub_timestamp",
            "'2026-01-02'",
            "1",
            "scrub_timestamp",
        ),
        (
            "federation_keys",
            "admitted_at",
            "'soon'",
            "1",
            "admitted_at",
        ),
        (
            "federation_keys",
            "mutated_at",
            "'later'",
            "1",
            "mutated_at",
        ),
        (
            "federation_keys",
            "attestation_evidence",
            "'not json'",
            "1",
            "attestation_evidence",
        ),
        (
            "federation_keys",
            "pubkey_ml_dsa_65_base64",
            "NULL",
            "1",
            "pubkey_ml_dsa_65_base64",
        ),
        (
            "federation_keys",
            "record_row_id",
            "NULL",
            "1",
            "record_row_id",
        ),
        ("federation_keys", "kid", "x'0102'", "1", "kid"),
        (
            "federation_revocations",
            "effective_at",
            "'x'",
            "1",
            "effective_at",
        ),
        (
            "federation_revocations",
            "revoked_at",
            "'x'",
            "1",
            "revoked_at",
        ),
        (
            "federation_revocations",
            "revoked_after",
            "'x'",
            "1",
            "revoked_after",
        ),
        (
            "federation_revocations",
            "admitted_at",
            "'x'",
            "1",
            "admitted_at",
        ),
        (
            "federation_revocations",
            "scrub_timestamp",
            "'x'",
            "1",
            "scrub_timestamp",
        ),
        (
            "federation_revocations",
            "revoked_key_sha256_ed25519_raw",
            "'AB'",
            "1",
            "revoked_key_sha256_ed25519_raw",
        ),
        (
            "federation_revocations",
            "revoked_key_sha256_ed25519_raw",
            "NULL",
            "1",
            "revoked_key_sha256_ed25519_raw",
        ),
        (
            "federation_revocations",
            "revoked_key_id",
            "NULL",
            "1",
            "revoked_key_id",
        ),
        (
            "federation_revocations",
            "revocation_envelope",
            "'{'",
            "1",
            "revocation_envelope",
        ),
        (
            "accord_active_halt",
            "latch_json",
            "'{not json'",
            "1",
            "latch_json",
        ),
        (
            "announced_peers",
            "first_seen_at",
            "'x'",
            "1",
            "first_seen_at",
        ),
        (
            "announced_peers",
            "last_seen_at",
            "'x'",
            "1",
            "last_seen_at",
        ),
        (
            "transport_destinations",
            "asserted_at",
            "'x'",
            "1",
            "asserted_at",
        ),
        (
            "transport_destinations",
            "last_seen_at",
            "'x'",
            "1",
            "last_seen_at",
        ),
        (
            "transport_destinations",
            "retired_at",
            "'x'",
            "1",
            "retired_at",
        ),
        (
            "transport_destinations",
            "admitted_at",
            "'x'",
            "1",
            "admitted_at",
        ),
        (
            "transport_destinations",
            "binding_provenance",
            "'other'",
            "1",
            "binding_provenance",
        ),
        ("transport_destinations", "epoch", "-1", "1", "epoch"),
        (
            "ceg_accord_rescan",
            "skipped_at_ms",
            "'x'",
            "1",
            "skipped_at_ms",
        ),
        (
            "local_removal_acks",
            "acked_at_ms",
            "'x'",
            "1",
            "acked_at_ms",
        ),
        (
            "local_removal_acks",
            "request_id",
            "x'0102'",
            "1",
            "request_id",
        ),
        ("ceg_roster_proposals", "row_id", "'AB'", "1", "row_id"),
        (
            "ceg_roster_proposals",
            "received_at",
            "'x'",
            "1",
            "received_at",
        ),
        (
            "ceg_roster_proposals",
            "settled_at",
            "'x'",
            "settled_at IS NOT NULL",
            "settled_at",
        ),
        (
            "ceg_roster_proposals",
            "outcome",
            "NULL",
            "settled_at IS NOT NULL",
            "outcome",
        ),
        (
            "ceg_roster_proposals",
            "settled_at",
            "NULL",
            "settled_at IS NOT NULL",
            "outcome",
        ),
    ];
    let given = Given::default();
    for (table, column, to, which, names) in cases {
        let sql = format!(
            "UPDATE {table} SET {column} = {to} WHERE rowid = (SELECT min(rowid) FROM {table} WHERE {which})"
        );
        let old = the_old_store().await;
        let conn = old.conn_handle();
        let conn = conn.lock();
        // some of them SQLite's own rules refuse, and then there is no such line
        conn.execute_batch("PRAGMA ignore_check_constraints = ON; PRAGMA foreign_keys = OFF")
            .expect("no rules");
        assert_eq!(conn.execute(&sql, []).expect("set"), 1, "{sql}");
        let of = TABLES.iter().filter(|t| t.name == *table);
        let wrong: Vec<_> = of
            .flat_map(|t| lines_of(&conn, t, &given))
            .filter_map(|(_, facts)| facts.err())
            .collect();
        assert!(
            wrong.contains(&NotRead(names)),
            "{table}.{column}: {wrong:?}"
        );
        // and no error names a value
        assert!(wrong.iter().all(|NotRead(c)| !c.contains(' ')));
    }
}

/// The same calls on both stores give the same answers for skips: the order, the first skip that stays, clearing what is not there, and the limit of feeds.
#[tokio::test]
async fn the_same_skips_on_both_stores() {
    macro_rules! calls {
        ($d:expr) => {{
            let d = &$d;
            let mut all: Vec<String> = vec![];
            let note =
                |p: &'static str, q: &'static str, pos: &'static str, ms| (feed(p, q, pos), ms);
            for (f, ms) in [
                note("statements", "peer-b", "p2", 20),
                note("statements", "peer-a", "p1", 10),
                note("statements", "peer-a", "p9", 30),
                note("blocks", "peer-a", "q1", 40),
                note("é", "peer", "e", 50),
            ] {
                all.push(format!("{:?}", d.note_accord_skip(&f, ms).await));
            }
            all.push(format!("{:?}", d.accord_skips().await));
            // another position than the first: nothing is cleared
            for (p, q, pos) in [
                ("statements", "peer-a", "p9"),
                ("statements", "peer-a", "p1"),
                ("statements", "peer-a", "p1"),
                ("nothing", "nobody", "x"),
                ("statements", "peer-b", ""),
            ] {
                all.push(format!("{:?}", d.clear_accord_skip(p, q, pos).await));
            }
            all.push(format!("{:?}", d.accord_skips().await));
            all
        }};
    }
    let sqlite = an_old_store().await;
    let ceg = CegBackend::open_in_memory().await.expect("open");
    let (was, is) = (calls!(sqlite), calls!(ceg));
    assert_eq!(was, is);
    assert!(was.iter().any(|a| a == "Ok(true)") && was.iter().any(|a| a == "Ok(false)"));
    // none at all
    let (empty, new) = (
        an_old_store().await,
        CegBackend::open_in_memory().await.expect("open"),
    );
    assert_eq!(
        format!("{:?}", empty.accord_skips().await),
        format!("{:?}", new.accord_skips().await)
    );
}

/// Of a key of an earlier edition and of a signed route nothing comes, and they are no damage.
#[tokio::test]
async fn nothing_comes_of_a_row_without_a_place() {
    let (old, given) = (the_old_store().await, Given::default());
    let conn = old.conn_handle();
    let conn = conn.lock();
    for (table, set) in [
        ("federation_keys", "edition = 1"),
        ("transport_destinations", "signature = 'sig'"),
        ("transport_destinations", "signed_envelope = '{}'"),
        ("transport_destinations", "attesting_key_id = 'k'"),
    ] {
        let of = TABLES.iter().find(|t| t.name == table).expect("its part");
        let nothing = || {
            let lines = lines_of(&conn, of, &given).into_iter();
            let empty = lines.map(|(_, facts)| facts.expect("it reads").is_empty());
            empty.filter(|is| *is).count()
        };
        conn.execute_batch("PRAGMA ignore_check_constraints = ON; SAVEPOINT form")
            .expect("a savepoint");
        assert_eq!(nothing(), 0, "{set}");
        let sql =
            format!("UPDATE {table} SET {set} WHERE rowid = (SELECT min(rowid) FROM {table})");
        assert_eq!(conn.execute(&sql, []).expect("set"), 1, "{set}");
        assert_eq!(nothing(), 1, "{set}");
        conn.execute_batch("ROLLBACK TO form; RELEASE form")
            .expect("as it was");
    }
}

/// At the limit of feeds a further feed's first skip is not recorded, on either store, also after a move; clearing one makes room.
#[tokio::test]
async fn the_limit_of_feeds_is_the_same() {
    let (old, given) = (an_old_store().await, Given::default());
    let fill = format!(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {MAX_ACCORD_RESCAN_FEEDS}) \
         INSERT INTO ceg_accord_rescan (plane, peer, from_position, skipped_at_ms) SELECT 'statements', 'peer-' || i, 'p', i FROM n"
    );
    assert_eq!(set(&old, &fill, &[]), MAX_ACCORD_RESCAN_FEEDS);
    let new = moved(&old, TABLES, &given).await;
    macro_rules! calls {
        ($d:expr) => {{
            let d = &$d;
            let mut all: Vec<String> = vec![];
            // a feed that is new: not recorded; one that is there: the same
            all.push(format!(
                "{:?}",
                d.note_accord_skip(&feed("blocks", "peer-new", "q"), 1)
                    .await
            ));
            all.push(format!(
                "{:?}",
                d.note_accord_skip(&feed("statements", "peer-1", "other"), 2)
                    .await
            ));
            all.push(format!("{}", d.accord_skips().await.expect("skips").len()));
            // one cleared makes room for the next
            all.push(format!(
                "{:?}",
                d.clear_accord_skip("statements", "peer-1", "p").await
            ));
            all.push(format!(
                "{:?}",
                d.note_accord_skip(&feed("blocks", "peer-new", "q"), 3)
                    .await
            ));
            let skips = d.accord_skips().await.expect("skips");
            all.push(format!("{}", skips.len()));
            all.push(format!("{:?}", skips.iter().find(|s| s.plane == "blocks")));
            all.push(format!("{:?}", skips.iter().find(|s| s.peer == "peer-1")));
            all
        }};
    }
    let (was, is) = (calls!(old), calls!(new));
    assert_eq!(was, is);
    assert_eq!(was[2], MAX_ACCORD_RESCAN_FEEDS.to_string());
    assert_eq!(was[5], MAX_ACCORD_RESCAN_FEEDS.to_string());
    assert!(was[6].contains("peer-new") && was[7] == "None", "{was:?}");
}

/// A receipt of a roster proposal is settled once and by its row id as SQLite does, and where there is none the answer is none.
#[tokio::test]
async fn the_same_settles_on_both_stores() {
    let (old, given) = (the_old_store().await, Given::default());
    let new = moved(&old, TABLES, &given).await;
    macro_rules! calls {
        ($d:expr) => {{
            let d = &$d;
            let mut all: Vec<String> = vec![];
            // open: settled now. Settled before: not again. Not held, and no hex at all: nothing
            for (id, outcome, day) in [
                (hx(11), "lands_quorum", 7),
                (hx(11), "withdrawn", 8),
                (hx(13), "withdrawn", 8),
                (hx(99), "withdrawn", 8),
                ("ABCD".to_owned(), "withdrawn", 8),
                (hx(12).to_uppercase(), "withdrawn", 8),
            ] {
                let said = d
                    .settle_edition2_roster_proposal(&id, outcome, at(day))
                    .await;
                all.push(format!("{said:?}"));
            }
            for identity in [None, Some("id-a"), Some("id-b")] {
                all.push(format!(
                    "{:?}",
                    d.list_open_edition2_roster_proposals(identity).await
                ));
            }
            for identity in ["id-a", "id-b"] {
                all.push(format!(
                    "{:?}",
                    d.list_settled_edition2_roster_proposals(identity).await
                ));
            }
            all
        }};
    }
    let (was, is) = (calls!(old), calls!(new));
    assert_eq!(was, is);
    assert!(was.iter().all(|a| !a.contains("Err")), "{was:?}");
    // settled: 13 (before), 15, 14 by the door and 11 now; open: 12
    let settled = new
        .list_settled_edition2_roster_proposals("id-a")
        .await
        .expect("list");
    assert_eq!(settled.len(), 4);
    let first = &settled[0];
    assert_eq!(
        (first.proposal_id.clone(), first.outcome.as_deref()),
        (hx(13), Some("lands_quorum"))
    );
    // none where there is none, and the same on a store that never had one
    let fresh = (
        an_old_store().await,
        CegBackend::open_in_memory().await.expect("open"),
    );
    for identity in [None, Some("id-a")] {
        let (was, is) = (
            fresh.0.list_open_edition2_roster_proposals(identity).await,
            fresh.1.list_open_edition2_roster_proposals(identity).await,
        );
        assert_eq!(format!("{was:?}"), format!("{is:?}"));
        assert_eq!(format!("{is:?}"), "Ok([])");
    }
    let (was, is) = (
        fresh.0.list_settled_edition2_roster_proposals("id-a").await,
        fresh.1.list_settled_edition2_roster_proposals("id-a").await,
    );
    assert_eq!(
        (format!("{was:?}"), format!("{is:?}")),
        ("Ok([])".into(), "Ok([])".into())
    );
}

/// The pruning of peers and routes finds the same notes after the move as before it.
#[tokio::test]
async fn the_same_notes_are_pruned() {
    use crate::retention::sqlite::{
        prune_announced_peers_not_seen_since_sqlite as old_peers,
        prune_transport_destinations_not_seen_since_sqlite as old_routes,
    };
    let (old, given) = (the_old_store().await, Given::default());
    let new = moved(&old, TABLES, &given).await;
    // the routes that are left, by who, which kind and where; no door lists them
    let routes_of_the_old = || {
        let conn = old.conn_handle();
        let conn = conn.lock();
        let mut st = conn
            .prepare("SELECT occurrence_key_id, transport_kind, destination FROM transport_destinations ORDER BY 1, 2")
            .expect("prepare");
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)));
        rows.expect("query")
            .collect::<Result<Vec<(String, String, String)>, _>>()
            .expect("rows")
    };
    let routes_of_the_new = async || {
        let all = kept(&new, &[ROUTES]).await;
        let mut routes: Vec<_> = all
            .into_iter()
            .filter(|((_, key), _)| key.len() > 1)
            .map(|(_, value)| serde_json::from_slice::<Route>(&value).expect("a route"))
            .map(|r| (r.key_id, r.kind, r.destination))
            .collect::<Vec<_>>();
        routes.sort();
        routes
    };
    assert_eq!(routes_of_the_old(), routes_of_the_new().await);
    for day in [0, 2, 3, 6, 9] {
        let cutoff = at(day);
        let (was, is) = (
            old_peers(&old, cutoff, 9).await,
            new.prune_announced_peers_not_seen_since(cutoff, 9).await,
        );
        assert_eq!(format!("{was:?}"), format!("{is:?}"), "peers at {day}");
        let (was, is) = (
            old_routes(&old, cutoff, 9).await,
            new.prune_transport_destinations_not_seen_since(cutoff, 9)
                .await,
        );
        assert_eq!(format!("{was:?}"), format!("{is:?}"), "routes at {day}");
        assert_eq!(
            routes_of_the_old(),
            routes_of_the_new().await,
            "routes at {day}"
        );
        assert_eq!(
            format!("{:?}", old.list_announced_peers().await),
            format!("{:?}", new.list_announced_peers().await),
            "the list at {day}"
        );
    }
}
