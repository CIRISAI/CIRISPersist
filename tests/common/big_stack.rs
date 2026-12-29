//! A long scenario on a large stack. In a debug build the poll frame of a long test
//! function alone can be close to the 2 MiB a test thread has (828 KB for
//! `audience_parity`, measured in 63.9.0), and the door's deepest path, a signature
//! check, needs the rest. A release build's frames are a fraction of that.

/// Runs `f`'s future to its end on a stack no scenario comes near.
pub fn big<F, Fut>(f: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(64 << 20)
                .build()
                .expect("runtime")
                .block_on(f());
        })
        .expect("thread")
        .join()
        .expect("the test body");
}
