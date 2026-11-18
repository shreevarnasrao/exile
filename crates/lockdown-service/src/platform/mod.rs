//! OS layer. Each OS module provides the same functions; the core makes every decision.

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use self::windows::run;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use self::linux::run;
