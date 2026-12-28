//! A clock for a scene whose rows are dated from 1970 on: it starts two days
//! in, inside what its key records cover, and goes on as time does. `later`
//! moves it for every test of the binary, so only one test of a binary may.

#![allow(dead_code)]

use ciris_persist::host::clock::{install, Clock, SystemClock};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, OnceLock};

const DAY_MS: i64 = 24 * 60 * 60 * 1000;

struct SceneClock {
    /// What is taken off the real time, ms.
    off: AtomicI64,
}

impl Clock for SceneClock {
    fn now(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc::now() - chrono::Duration::milliseconds(self.off.load(Ordering::SeqCst))
    }
    fn monotonic(&self) -> std::time::Duration {
        SystemClock.monotonic()
    }
}

fn clock() -> &'static Arc<SceneClock> {
    static CLOCK: OnceLock<Arc<SceneClock>> = OnceLock::new();
    CLOCK.get_or_init(|| {
        let real = chrono::Utc::now().timestamp_millis();
        let clock = Arc::new(SceneClock {
            off: AtomicI64::new(real - 2 * DAY_MS),
        });
        install(clock.clone());
        clock
    })
}

/// The scene's time; the first call installs the clock.
pub fn now() -> chrono::DateTime<chrono::Utc> {
    clock().now()
}

pub fn now_ms() -> u64 {
    u64::try_from(now().timestamp_millis()).expect("after 1970")
}

/// Move the clock on.
pub fn later(ms: i64) {
    clock().off.fetch_sub(ms, Ordering::SeqCst);
}
