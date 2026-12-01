use std::sync::OnceLock;
use tokio::runtime::{Builder, Runtime};

static RUNTIME: OnceLock<Runtime> = OnceLock::new();

/// Returns a reference to the process-wide lazy multi-threaded Tokio runtime.
///
/// Stored in a `OnceLock` static so worker threads are never torn down inside
/// C `atexit` / Neovim `VimLeavePre` handlers, preventing shutdown deadlocks or
/// crashes when exiting with in-flight requests.
pub fn runtime() -> &'static Runtime {
    RUNTIME.get_or_init(|| {
        let worker_threads = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 4))
            .unwrap_or(2);

        Builder::new_multi_thread()
            .worker_threads(worker_threads)
            .thread_name("nvim-http-rs")
            .enable_all()
            .build()
            .expect("failed to initialize nvim-http-rs tokio runtime")
    })
}
