//! A room read and a person's keys on a small thread stack.
//!
//! A host may call a read with `block_on` from a thread it did not size: a
//! tokio worker and a Rust thread have 2 MiB, a secondary thread on macOS
//! and iOS has 512 KiB. The read's futures are polled on the calling
//! thread, so its frames and the Kernel's must fit there. The world is
//! built on a big stack (signing and the door are not what is measured);
//! only the reads run on the small one.
//!
//! Debug builds have frames several times larger and are not what a host
//! ships: the tests run in release (`cargo test --release`), where CI's
//! macOS job runs them.

#![cfg(feature = "sqlite")]
#![allow(dead_code, unused_imports, unused_macros)]

#[macro_use]
#[path = "common/unread_world.rs"]
mod uw;

use uw::{world, World};

/// Both reads on a thread of `stack` bytes, polled there by `block_on`
/// through the handle of the runtime that built the world.
fn reads_on(stack: usize) {
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(64 << 20)
                .build()
                .expect("runtime");
            let w: World = rt.block_on(world("sqlite::memory:"));
            let handle = rt.handle().clone();
            let w = &w;
            let (room, keys) = std::thread::scope(|s| {
                std::thread::Builder::new()
                    .stack_size(stack)
                    .spawn_scoped(s, move || {
                        handle.block_on(async { (w.room().await, w.keys().await) })
                    })
                    .expect("the small thread")
                    .join()
                    .expect("the reads fit the stack")
            });
            let room = room.expect("the room reads");
            assert!(!room.is_empty(), "the room has its founders");
            let keys = keys.expect("the person's keys read");
            assert!(!keys.is_empty(), "the person has its own key");
        })
        .expect("thread")
        .join()
        .expect("the test body");
}

#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "release frames are what a host ships; run with --release"
)]
fn the_reads_fit_a_512_kib_stack() {
    reads_on(512 << 10);
}

#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "release frames are what a host ships; run with --release"
)]
fn the_reads_fit_a_2_mib_stack() {
    reads_on(2 << 20);
}

/// A measurement, not a gate: the reads on a stack of
/// `CIRIS_READ_STACK_KIB` KiB, in whatever profile the run builds. An
/// overflow aborts the process, so each size is its own run. CI's macOS
/// job reports the debug sizes that fit.
#[test]
#[ignore = "a measurement: set CIRIS_READ_STACK_KIB and run with --ignored"]
fn the_reads_fit_the_named_stack() {
    let kib: usize = std::env::var("CIRIS_READ_STACK_KIB")
        .expect("CIRIS_READ_STACK_KIB names the stack")
        .parse()
        .expect("CIRIS_READ_STACK_KIB is a count of KiB");
    reads_on(kib << 10);
}
