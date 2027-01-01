//! **Whoever is let in later reads the room also where somebody was put out whose reports were
//! open** (CC 3.3.4, CC 4.5.13, CC 2.7.10; v63.11.0). The removal names those reports, and a report
//! names its item: all of it is behind every later row of the room. A small file's row goes whole
//! when it is withdrawn, so a report of one is not named. Two stores.
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;
#[macro_use]
#[path = "common/unread_world.rs"]
mod uw;

use ciris_persist::ask::audience::{may_receive, MayReceive};
use ciris_persist::ask::moderation::{content_class_flag, reports_to_name, Flag};
use ciris_persist::ask::produce::{
    content_row, content_withdraw, counted_removal, file_row, further_voice, Change, ContentFacts,
    FileAddress, FileBody, GroupKind, Retraction, RoomVoice, VoiceEntries,
};
use ciris_persist::ask::rows::{load_row, Loaded};
use ciris_persist::ask::seats::{concluded_room, group_id32};
use ciris_persist::federation::edition2::names::RowId;
use ciris_verify_core::cde::Value;
use sha2::Digest as _;
use uw::{person, sign, world};

async fn a_reporter_is_put_out(dsn: &str) {
    for as_told in [true, false] {
        let w = world(dsn).await;
        let (a, b, c, x) = (&w.ra, &w.rb, &w.rc, &w.x);
        let dir = w.engine().federation_directory();
        let gid = group_id32(&w.group).expect("a group");
        let now = chrono::Utc::now().timestamp_millis();
        let at = u64::try_from(now).expect("an instant") - 10_000;
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &w.group,
            head: &w.head.0,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: at,
        };
        let words = Value::Map(vec![(Value::Text("n".into()), Value::Uint(1))]);
        let said = content_row(&c.pen, "chat:message:v1", &words, &facts).expect("a message");
        let said = w.put(&sign(c, &said.draft).await, "a message").await;
        let bytes = uuid::Uuid::new_v4().to_string().into_bytes();
        let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(&bytes)));
        let body = FileBody::Public {
            format: "text/plain",
            name: "f.txt",
            codec: None,
        };
        let (address, size) = (FileAddress::Digest(&digest), bytes.len() as u64);
        let file = file_row(&c.pen, address, size, Some(&bytes), &body, &facts);
        let of_the_file = sign(c, &file.expect("a small file").draft).await;
        let file = w.put(&of_the_file, "a small file").await;
        let mut reports: Vec<RowId> = Vec::new();
        for item in [&said, &file] {
            let flag = Flag {
                after: &[],
                item: &item.0,
                author: &c.pen.iss,
                class: "reported",
            };
            let flag = content_class_flag(&b.pen, &w.act(at + 1), &flag).expect("a report");
            reports.push(w.put(&sign(b, &flag).await, "B's report").await);
        }
        let told = reports_to_name(dir.as_ref(), &gid, &b.pen.iss, now).await;
        let told = told.expect("what the removal names");
        assert_eq!(
            (&told.cites[..], &told.left_out[..]),
            (&reports[..1], &reports[1..])
        );

        // A and C put B out; `as_told`, or naming every report
        let named = if as_told { &reports[..1] } else { &reports[..] };
        let named: Vec<[u8; 32]> = named.iter().map(|r| r.0).collect();
        let change = Change {
            kind: GroupKind::Community,
            group: &w.group,
            member: &b.pen.iss,
            head: &w.head.0,
            further_heads: &[],
            effective_at_ms: at + 2,
            asserted_at_ms: at + 2,
            voice: RoomVoice::Public,
            voice_entries: VoiceEntries::Cite(&named),
        };
        let out = counted_removal(&a.pen, &change, at + 2, &[], None).expect("a removal");
        let out = sign(a, &out).await;
        let head = w.put(&out, "A puts B out").await;
        let more = further_voice(&out, &c.pen).expect("a voice");
        w.put(&sign(c, &more).await, "and so does C").await;
        let back = Retraction {
            target_statement: &of_the_file,
            head: &w.head.0,
            voice: RoomVoice::Public,
            asserted_at_ms: at + 3,
        };
        // the bytes of whose keys are here go at once
        let keys = w.engine().set_local_device_keys(Default::default()).await;
        keys.expect("the keys");
        let back = content_withdraw(&c.pen, &back).expect("a withdrawal");
        w.put(&sign(c, &back).await, "C withdraws the file").await;
        w.invites(a, &[c], x, &[head], at + 4).await;
        let here = w.room().await.expect("the room");
        assert!(here.contains(&x.pen.iss) && !here.contains(&b.pen.iss));

        let there = person("sqlite::memory:").await.engine;
        let all = dir.edition2_statements_since(None, 1_000).await;
        for st in all.expect("all") {
            let id = RowId::of_statement(&st.bytes).expect("a row");
            let may = may_receive(dir.as_ref(), &id, &x.pen.iss).await;
            if matches!(may.expect("read"), MayReceive::Yes) {
                let kept = there.put_edition2_statement(&st.bytes, None).await;
                kept.expect("kept");
            }
        }
        let gone = load_row(dir.as_ref(), &file).await.expect("read");
        assert!(!matches!(gone, Loaded::Row(_)), "the file's row went whole");
        let room = concluded_room(there.federation_directory().as_ref(), &gid).await;
        let reads = room.is_ok_and(|r| *r.roster() == here);
        assert_eq!(reads, as_told, "X reads the room; as told: {as_told}");
    }
}

both_alone!(
    sqlite_a_newcomer_reads_a_room_that_put_a_reporter_out,
    postgres_a_newcomer_reads_a_room_that_put_a_reporter_out,
    a_reporter_is_put_out
);
