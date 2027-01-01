//! **An item that went because nobody answered its report stays gone when the reporter leaves
//! later** (CC 4.5.13; v63.11.0). A file of its own: it moves the clock of the process.
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;
#[macro_use]
#[path = "common/unread_world.rs"]
mod uw;

use ciris_persist::ask::moderation::{
    content_class_flag, items_view, report_state, Flag, PageItem, RoomAct,
};
use ciris_persist::ask::produce::{
    content_row, content_withdraw, further_voice, resign, ContentFacts, GroupKind, ResignRefs,
    Retraction, RoomVoice,
};
use ciris_persist::ask::seats::group_id32;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::host::clock::{install, FixedClock};
use ciris_persist::present::k5::moderation::ReportState;
use ciris_verify_core::cde::Value;
use std::sync::Arc;
use std::time::Duration;
use uw::{sign, world, DAY_MS};

/// How B, who made the report, goes.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Goes {
    /// They leave after the close.
    Later,
    /// A signed their removal before it, and C, whose voice completes it, after.
    HalfBefore,
    /// Both had signed before it.
    Before,
    /// Both had, and B hands over a row that the report names only after it.
    BeforeAndHides,
    /// B does so, and leaves after that.
    HidesAndLater,
    /// Both had, and the head that B reports at counts only by a voice that B gives after it.
    BeforeAndKeepsAVoice,
}

/// The process has one clock, and `cargo test` runs these tests as threads of one process.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn the_reporter_goes(dsn: &str, how: Goes) {
    let _alone = ONE_AT_A_TIME.lock().await;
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
    // B has taken back a message of their own, and nobody has that row yet
    let own = content_row(&w.rb.pen, "chat:message:v1", &words, &facts).expect("a message");
    let own = sign(&w.rb, &own.draft).await;
    w.put(&own, "a message of B's").await;
    let hidden = Retraction {
        target_statement: &own,
        head: &w.head.0,
        voice: RoomVoice::Public,
        asserted_at_ms: at,
    };
    let hidden = content_withdraw(&w.rb.pen, &hidden).expect("a withdrawal");
    let hidden = sign(&w.rb, &hidden).await;
    let named = RowId::of_statement(&hidden).expect("a row").0;
    let hides = matches!(how, Goes::BeforeAndHides | Goes::HidesAndLater);
    let later = matches!(how, Goes::Later | Goes::HidesAndLater);
    let flag = Flag {
        after: if hides {
            std::slice::from_ref(&named)
        } else {
            &[]
        },
        item: &item.0,
        author: &w.rc.pen.iss,
        class: "reported",
    };
    // A lets X in, and B keeps the voice back that would decide it
    let keeps = how == Goes::BeforeAndKeepsAVoice;
    let head = match keeps {
        true => w.invites(&w.ra, &[], &w.x, &[w.head], at - 100).await,
        false => w.head,
    };
    let held = dir.edition2_voices(&head).await.expect("its voices");
    let voice = further_voice(&held[0], &w.rb.pen).expect("a voice");
    let voice = sign(&w.rb, &voice).await;
    let act = RoomAct {
        head: &head.0,
        ..w.act(at + 1)
    };
    let flag = content_class_flag(&w.rb.pen, &act, &flag).expect("a report");
    let report = w.put(&sign(&w.rb, &flag).await, "B's report").await;

    let (by_a, by_c) = w.removal_of(&w.rb, at + 2).await;
    if !later {
        w.put(&by_a, "A puts B out").await;
    }
    let before = hides && !later || how == Goes::Before || keeps;
    if before {
        w.put(&by_c, "and so does C").await;
    }

    // three days later: the window of two days closed, and nobody answered
    clock.advance(Duration::from_secs(3 * 86_400));
    let now = (start + chrono::Duration::days(3)).timestamp_millis();
    let state = async || {
        let state = report_state(dir.as_ref(), &gid, &report, None, now).await;
        state.expect("read")
    };
    if hides {
        w.put(&hidden, "what the report names").await;
    }
    if keeps {
        w.put(&voice, "the voice that B kept back").await;
    }
    if before {
        assert_ne!(
            state().await,
            ReportState::Removed,
            "{how:?}: it asked nobody"
        );
        return;
    }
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
    clock.advance(Duration::from_secs(3_600));
    if later {
        let bye = sign(&w.rb, &bye.expect("a resignation")).await;
        w.put(&bye, "B leaves").await;
    } else {
        w.put(&by_c, "C puts B out as well").await;
    }
    let room = w.room().await.expect("the room");
    assert!(!room.contains(&w.rb.pen.iss), "B is out: {how:?}");
    assert_eq!(
        state().await,
        ReportState::Removed,
        "it went before: {how:?}"
    );
    let page = items_view(dir.as_ref(), &gid, &[item], &w.ra.pen.iss, now).await;
    assert_ne!(page.expect("the page")[0].1, PageItem::Shown, "{how:?}");
}

async fn later(dsn: &str) {
    the_reporter_goes(dsn, Goes::Later).await;
}

async fn half_before(dsn: &str) {
    the_reporter_goes(dsn, Goes::HalfBefore).await;
}

async fn before(dsn: &str) {
    the_reporter_goes(dsn, Goes::Before).await;
}

async fn before_and_hides(dsn: &str) {
    the_reporter_goes(dsn, Goes::BeforeAndHides).await;
}

async fn hides_and_later(dsn: &str) {
    the_reporter_goes(dsn, Goes::HidesAndLater).await;
}

async fn before_and_keeps_a_voice(dsn: &str) {
    the_reporter_goes(dsn, Goes::BeforeAndKeepsAVoice).await;
}

both_alone!(
    sqlite_what_went_before_its_reporter_left_stays_gone,
    postgres_what_went_before_its_reporter_left_stays_gone,
    later
);
both_alone!(
    sqlite_what_went_before_their_removal_counted_stays_gone,
    postgres_what_went_before_their_removal_counted_stays_gone,
    half_before
);
both_alone!(
    sqlite_a_report_of_one_who_was_out_asks_nobody,
    postgres_a_report_of_one_who_was_out_asks_nobody,
    before
);
both_alone!(
    sqlite_nor_where_they_hand_over_later_what_it_names,
    postgres_nor_where_they_hand_over_later_what_it_names,
    before_and_hides
);
both_alone!(
    sqlite_what_went_on_a_late_report_stays_gone,
    postgres_what_went_on_a_late_report_stays_gone,
    hides_and_later
);
both_alone!(
    sqlite_nor_where_they_kept_a_voice_back,
    postgres_nor_where_they_kept_a_voice_back,
    before_and_keeps_a_voice
);
