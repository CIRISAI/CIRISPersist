//! A change of the master key gives no block of memory back with the text of a secret or the old key in it: each block is searched before the
//! allocator gets it. **It does not see the stack**, nor a key that the test does not know, as the one that is derived for each secret.
#![cfg(all(feature = "secrets", feature = "ceg-under-test"))]
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

use ciris_persist::secrets::SecretsService;
use ciris_persist::store::ceg::CegBackend;

const TEXT: &[u8] = b"a-made-up-text-that-nobody-else-has";
const MASTER: [u8; 32] = *b"a-made-up-key-of-thirty-two-byte";

static LOOKS: AtomicBool = AtomicBool::new(false);
static TEXTS: AtomicUsize = AtomicUsize::new(0);
static KEYS: AtomicUsize = AtomicUsize::new(0);

struct Searched;

/// # Safety
/// `size` bytes from `at` on belong to a block that is still held.
unsafe fn search(at: *const u8, size: usize) {
    if !LOOKS.load(SeqCst) {
        return;
    }
    // volatile, for the block may have bytes that were never written
    let holds = |mark: &[u8]| {
        (0..(size + 1).saturating_sub(mark.len()))
            .any(|n| (0..mark.len()).all(|m| at.add(n + m).read_volatile() == mark[m]))
    };
    if holds(TEXT) {
        TEXTS.fetch_add(1, SeqCst);
    }
    if holds(&MASTER) {
        KEYS.fetch_add(1, SeqCst);
    }
}

unsafe impl GlobalAlloc for Searched {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        search(at, layout.size());
        System.dealloc(at, layout);
    }
    // `realloc` is the default one: a new block, a copy, and `dealloc` of the old one
}

#[global_allocator]
static ALL: Searched = Searched;

#[tokio::test]
async fn a_change_gives_no_text_back_unwiped() {
    let ceg = CegBackend::open_in_memory().await.expect("a store");
    let me = || "me".to_owned();
    let old = ceg.rotate_master_key(Some(MASTER.to_vec()), me()).await;
    old.expect("a key");
    let text = String::from_utf8(TEXT.to_vec()).expect("a text");
    let stored = ceg.store_secret("a".into(), text, me()).await;
    stored.expect("stored");
    let new = ceg.rotate_master_key(None, me()).await.expect("a key");
    // the search finds what is there
    LOOKS.store(true, SeqCst);
    drop(std::hint::black_box(TEXT.to_vec()));
    assert_eq!(TEXTS.swap(0, SeqCst), 1);
    let done = ceg.reencrypt_all(new, me()).await;
    LOOKS.store(false, SeqCst);
    assert!(done.expect("an answer").success);
    assert_eq!((TEXTS.load(SeqCst), KEYS.load(SeqCst)), (0, 0));
}
