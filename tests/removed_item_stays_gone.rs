//! **An item that went because nobody answered its report stays gone when the reporter leaves
//! later** (CC 4.5.13; v63.11.0). A file of its own: it moves the clock of the process.
#![cfg(feature = "sqlite")]

#[macro_use]
#[path = "common/unread_world.rs"]
mod uw;

use ciris_persist::ask::moderation::{
    content_class_flag, items_view, report_state, Flag, PageItem,
};
use ciris_persist::ask::produce::{
    content_row, resign, ContentFacts, GroupKind, ResignRefs, RoomVoice,
};
use ciris_persist::ask::seats::group_id32;
use ciris_persist::host::clock::{install, FixedClock};
use ciris_persist::present::k5::moderation::ReportState;
use ciris_verify_core::cde::Value;
use std::sync::Arc;
use std::time::Duration;
use uw::{sign, world, DAY_MS};

async fn a_removed_item_stays_gone(dsn: &str) {
    let start = chrono::Utc::now();
    let clock = Arc::new(FixedClock::new(start));
    install(clock.clone());
    let w = world(dsn).await;
    let dir = w.engine().federation_directory();
    let gid = group_id32(&w.group).expect("a group");
    let at = u64::try_from(start.timestamp_millis()).expect("an instant") - 10_000;
    let words = Value::Map(vec![(Value::Text("n".into()), Value::Uint(1))]);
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
    let said = content_row(&w.rc.pen, "chat:message:v1", &words, &facts).expect("a message");
    let item = w.put(&sign(&w.rc, &said.draft).await, "a message").await;
    let flag = Flag {
        after: &[],
        item: &item.0,
        author: &w.rc.pen.iss,
        class: "reported",
    };
    let flag = content_class_flag(&w.rb.pen, &w.act(at + 1), &flag).expect("a report");
    let report = w.put(&sign(&w.rb, &flag).await, "B's report").await;

    // three days later: the window of two days closed, and nobody answered
    clock.advance(Duration::from_secs(3 * 86_400));
    let now = (start + chrono::Duration::days(3)).timestamp_millis();
    let state = async || {
        let state = report_state(dir.as_ref(), &gid, &report, None, now).await;
        state.expect("read")
    };
    assert_eq!(state().await, ReportState::Removed);
    let refs = ResignRefs::PublicRoom {
        head: &w.head.0,
        voice: None,
        cites: &[],
        trusted_through: &[],
    };
    let bye = resign(
        &w.rb.pen,
        GroupKind::Community,
        &w.group,
        &refs,
        None,
        at + 3 * DAY_MS,
    );
    let bye = sign(&w.rb, &bye.expect("a resignation")).await;
    w.put(&bye, "B leaves").await;
    assert_eq!(state().await, ReportState::Removed, "it went before B left");
    let page = items_view(dir.as_ref(), &gid, &[item], &w.ra.pen.iss, now).await;
    assert_ne!(page.expect("the page")[0].1, PageItem::Shown);
}

both!(
    sqlite_what_went_before_its_reporter_left_stays_gone,
    postgres_what_went_before_its_reporter_left_stays_gone,
    a_removed_item_stays_gone
);
