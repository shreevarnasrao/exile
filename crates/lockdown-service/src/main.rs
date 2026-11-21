//! lockdownd: the enforcer. Windows: a SYSTEM service. Linux: a root systemd service (R33, R39).
//!
//! Loop, every 500 ms: snapshot processes -> core::enforce::plan -> act. Every 10 min (and at start,
//! after resume, and after a network change): refresh trusted time. Serve the pipe on its own thread.

mod engine;
mod platform;
mod server;
mod store;
#[cfg(any(windows, test))]
mod svclog;
mod timesrc;

fn main() {
    platform::run();
}
