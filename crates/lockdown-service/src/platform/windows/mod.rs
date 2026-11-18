//! Windows: service control, process snapshot, minimize and kill, named pipe, boot id, time
//! sources (R33 to R37). `run` dispatches the lockdownd subcommands.

mod install;
mod service;

pub mod pipe;
pub mod procs;

/// The lockdownd entry point: dispatch one subcommand and exit with its code (R33).
pub fn run() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match parse_args(&args) {
        Ok(Subcommand::Service) => service::run_service(),
        Ok(Subcommand::Console) => service::run_console(),
        Ok(Subcommand::Install) => install::install(),
        Ok(Subcommand::Ensure) => install::ensure(),
        Ok(Subcommand::Uninstall) => install::uninstall(),
        Ok(Subcommand::UninstallCheck) => install::uninstall_check(),
        Err(why) => {
            eprintln!("lockdownd: {why}");
            eprintln!("usage: lockdownd <service|console|install|ensure|uninstall|uninstall-check>");
            2
        }
    };
    std::process::exit(code);
}

/// One subcommand of `lockdownd` (R33).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Subcommand {
    /// Start the service loop under the SCM.
    Service,
    /// The same loop in the foreground, for tests and debugging.
    Console,
    /// Create and start the service (R33).
    Install,
    /// The watchdog job: start the service when it is not running (R36).
    Ensure,
    /// Refused while locked, then remove everything (R22).
    Uninstall,
    /// 0 not locked, 3 locked, 4 unreachable (R22).
    UninstallCheck,
}

/// Parse the subcommand from the process arguments. Exactly one argument is allowed.
fn parse_args(args: &[String]) -> Result<Subcommand, String> {
    if args.len() != 1 {
        return Err(format!(
            "expected exactly one subcommand, got {} arguments",
            args.len()
        ));
    }
    match args[0].as_str() {
        "service" => Ok(Subcommand::Service),
        "console" => Ok(Subcommand::Console),
        "install" => Ok(Subcommand::Install),
        "ensure" => Ok(Subcommand::Ensure),
        "uninstall" => Ok(Subcommand::Uninstall),
        "uninstall-check" => Ok(Subcommand::UninstallCheck),
        other => Err(format!("unknown subcommand {other:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn r33_lockdownd_parse_subcommands() {
        assert_eq!(parse_args(&args(&["service"])), Ok(Subcommand::Service));
        assert_eq!(parse_args(&args(&["console"])), Ok(Subcommand::Console));
        assert_eq!(parse_args(&args(&["install"])), Ok(Subcommand::Install));
        assert_eq!(parse_args(&args(&["ensure"])), Ok(Subcommand::Ensure));
        assert_eq!(
            parse_args(&args(&["uninstall"])),
            Ok(Subcommand::Uninstall)
        );
        assert_eq!(
            parse_args(&args(&["uninstall-check"])),
            Ok(Subcommand::UninstallCheck)
        );
    }

    #[test]
    fn r33_lockdownd_parse_rejects() {
        assert!(parse_args(&args(&[])).is_err(), "no subcommand is an error");
        assert!(
            parse_args(&args(&["install", "extra"])).is_err(),
            "two arguments are an error"
        );
        assert!(
            parse_args(&args(&["start"])).is_err(),
            "an unknown subcommand is an error"
        );
    }
}
