//! A test subscriber for the verdict log: with `CIRIS_VERDICT_LOG=1` the
//! target `ciris_persist::verdict` is written to the captured test output, so a
//! red test shows the decisions the reading took. Call [`init`] first in a test.
#![allow(dead_code)]

pub fn init() {
    if std::env::var("CIRIS_VERDICT_LOG").as_deref() != Ok("1") {
        return;
    }
    let _ = tracing_subscriber::fmt()
        .with_env_filter("ciris_persist::verdict=debug")
        .with_test_writer()
        .with_ansi(false)
        .try_init();
}
