//! What a walk from the beginning of the log holds in memory, counted by the allocator. One test, for others beside it would be counted too.
mod log_common;
use ceg_store::{log::Log, sim::SimFiles, types::Put};
use log_common::*;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::{
        atomic::{AtomicUsize, Ordering::Relaxed},
        Arc,
    },
};

struct Counted;
static NOW: AtomicUsize = AtomicUsize::new(0);
static MOST: AtomicUsize = AtomicUsize::new(0);

// The crate has no unsafe code. This is a test, and an allocator cannot be written without it.
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        MOST.fetch_max(NOW.fetch_add(l.size(), Relaxed) + l.size(), Relaxed);
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        NOW.fetch_sub(l.size(), Relaxed);
        System.dealloc(p, l)
    }
}

#[global_allocator]
static COUNTED: Counted = Counted;

const ROWS: u32 = 200_000;
const ERASED: usize = ROWS as usize / 10;

#[derive(Clone, Copy, Debug, PartialEq)]
enum When {
    Never,
    Soon,
    AtTheEnd,
}

/// The most a walk held, over what there was before it.
fn walk(when: When, voices: bool) -> usize {
    let files = SimFiles::from_disk(Default::default(), false);
    let mut log = Log::open(Arc::new(files), Default::default(), Default::default()).unwrap().0;
    let id = |i: u32| {
        let mut b = [9; 32];
        b[..4].copy_from_slice(&i.to_le_bytes());
        b
    };
    let mut wait = vec![];
    for from in (0..ROWS).step_by(5000) {
        let all: Vec<_> = (from..from + 5000).map(id).collect();
        let puts: Vec<_> =
            all.iter().map(|i| Put { statement: *i, row: *i, first_held: 1, bytes: b"\0\0\0text" }).collect();
        wait.extend(log.put(&puts, &TestRule).unwrap().entries.into_iter().step_by(10));
        if when == When::Soon || when == When::AtTheEnd && from + 5000 == ROWS {
            for e in wait.drain(..) {
                match voices {
                    true => log.erase_voice(&e.row, e.number, e.at, &TestRule).map(drop).unwrap(),
                    false => log.erase(&e.row, &[e.at], &TestRule).map(drop).unwrap(),
                }
            }
        }
    }
    drop(wait);
    let (mut told, mut erased, before) = (0, 0, NOW.load(Relaxed));
    MOST.store(before, Relaxed);
    log.walk(Default::default(), &TestRule, &mut |c| {
        told += c.entries.len();
        erased += c.erased_voices.len() + c.erased.len();
        Ok(())
    })
    .unwrap();
    assert_eq!((told, erased), (ROWS as usize, if when == When::Never { 0 } else { ERASED }));
    MOST.load(Relaxed) - before
}

/// An erased statement is held until its record comes, and no longer.
#[test]
fn a_walk_from_the_beginning() {
    let none = walk(When::Never, false);
    for voices in [false, true] {
        for (when, most) in [(When::Soon, 300 << 10), (When::AtTheEnd, 160 * ERASED)] {
            let more = walk(when, voices).saturating_sub(none);
            println!(
                "{ERASED} of {ROWS} erased, voices {voices}, {when:?}: {none} bytes and {more} more, {} for each",
                more / ERASED
            );
            assert!(more < most, "voices {voices}, {when:?}: {more}");
            assert!(when == When::Soon || more > 40 * ERASED, "it holds nothing: {more}");
        }
    }
}
