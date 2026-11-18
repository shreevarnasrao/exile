//! Linux: /proc snapshot, SIGKILL, unix socket with SO_PEERCRED, boot id, time sources.

pub mod procs;
pub mod service;
pub mod socket;

/// The lockdownd entry point (T21B, R36, R37, R39): dispatch on argv[1].
pub fn run() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match service::parse_args(&args) {
        Some(service::Command::Run) => service::run_daemon(),
        Some(service::Command::Status) => service::status_cmd(),
        Some(service::Command::UninstallCheck) => service::uninstall_check_cmd(),
        None => service::usage(),
    };
    std::process::exit(code);
}
