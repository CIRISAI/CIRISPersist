//! A record the agent forgot in one of its two places, before the other heard of it. Needs `agent_places` beside it.
#![allow(dead_code)] // not every test that has this file asks for all

use super::agent_places::*;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::Engine;
use serde_json::json;

/// What the second place did before the forgetting's row went from the first.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Second {
    /// It heard that the agent forgot the record.
    Heard,
    /// It did not hear of it, and wrote nothing.
    Idle,
    /// It did not hear of it, and wrote of the record.
    Wrote,
}

/// What both places show of the record in the end, where the row of the forgetting went at the first place alone.
pub const SHOWN: [(Second, [Option<i32>; 2]); 3] = [
    (Second::Heard, [None, None]),
    // it is told that a version is withdrawn, and nobody tells it that the record is forgotten
    (Second::Idle, [None, Some(1)]),
    // what was forgotten is there again, changed as the second place had it
    (Second::Wrote, [Some(2), Some(2)]),
];

/// Both places keep `user/1`, and the first forgets it. The row of that forgetting.
pub async fn forgotten(t: &Two, second: Second) -> RowId {
    put(t.one(), "user/1", json!({"n": 1})).await;
    t.meet().await;
    if second == Second::Wrote {
        put(t.two(), "user/1", json!({"n": 2})).await;
    }
    assert!(forget(t.one(), "user/1").await);
    if second == Second::Heard {
        t.meet().await;
    }
    let said = versions(t.one(), "user/1").await.forgettings;
    assert_eq!(said.len(), 1);
    said[0].row
}

pub async fn voices(e: &Engine, row: &RowId) -> Vec<Vec<u8>> {
    let voices = e.federation_directory().edition2_voices(row).await;
    voices.expect("a read")
}

/// What each place shows of `user/1` once all that crosses has crossed. At least so many statements have to cross: where none does, the
/// places have not told each other anything.
pub async fn shown(t: &Two, crossing: usize) -> [Option<i32>; 2] {
    let before = t.wire.lock().await.crossed();
    for _ in 0..3 {
        t.cross().await;
        sync_all(t.one()).await;
        sync_all(t.two()).await;
    }
    let now = t.wire.lock().await.crossed();
    assert!(now >= before + crossing, "{before} and then {now} crossed");
    [shows(t.one()).await, shows(t.two()).await]
}

/// The same after everything was offered again. A place that heard of the forgetting tells of it only then.
pub async fn shown_again(t: &Two) -> [Option<i32>; 2] {
    t.forget_what_crossed().await;
    shown(t, 15).await
}

pub async fn shows(e: &Engine) -> Option<i32> {
    let words = says(e, "user/1").await?;
    let n = words["n"].as_i64().expect("a number");
    Some(i32::try_from(n).unwrap())
}
