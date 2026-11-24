//! lockdownctl: the scriptable client of the pipe, for tests and UI automation. Same rules as the UI.
//!
//! Every subcommand is turned into a `lock::Change` inside `Request::Change` and the JSON of the
//! `Response` goes to stdout. Exit 0 on `Ok`/`Status`/`Recent` and on `uninstall-check` when
//! nothing is locked, 3 on `Error` and on `uninstall-check` while locked, 2 on bad usage, 4
//! when the pipe cannot be opened (part 5). Argument parsing uses only std. Ids are random 16 hex
//! characters. IST times use a local parser (the `ist` crate belongs to another worker):
//! `days_from_civil*86400000 + h*3600000 + m*60000 - 19800000`. `add-app`/`remove-app` read the
//! saved lists from `Response::Status` first, so the `Change::UpdateList` they send replaces the
//! whole list, not a slice of it. A repeat in `schedule` always carries `--until` and
//! `--work`/`--break` go together (docs/DECISIONS.md).

use lockdown_client::{app_entry, read_token, Client};
use lockdown_core::ipc::{self, Request, Response};
use lockdown_core::lock::Change;
use lockdown_core::model::{
    AppList, BlockAction, Breaks, EndRule, ListKind, Repeat, Schedule, Settings,
};

fn main() {
    let mut args = Vec::new();
    for arg in std::env::args_os().skip(1) {
        match arg.into_string() {
            Ok(arg) => args.push(arg),
            Err(_) => {
                eprintln!("lockdownctl: bad usage: an argument is not valid text");
                std::process::exit(2);
            }
        }
    }
    std::process::exit(run(&args));
}

fn run(args: &[String]) -> i32 {
    let cmd = match parse(args) {
        Ok(cmd) => cmd,
        Err(e) => {
            eprintln!("lockdownctl: bad usage: {e}");
            return 2;
        }
    };
    let token = match read_token() {
        Ok(token) => token,
        Err(e) => {
            eprintln!("lockdownctl: cannot read the token: {e}");
            return 4;
        }
    };
    let mut client = match Client::connect(&token) {
        Ok(client) => client,
        Err(e) => {
            eprintln!("lockdownctl: cannot connect: {e}");
            return 4;
        }
    };
    if cmd == Command::UninstallCheck {
        return uninstall_check(client);
    }
    match ask(cmd, &mut client) {
        Ok(resp) => {
            println!("{}", ipc::encode(&resp).trim_end());
            match resp {
                Response::Error { .. } => 3,
                _ => 0,
            }
        }
        Err(e) => {
            eprintln!("lockdownctl: {e}");
            4
        }
    }
}

/// Ask the service one command. `add-app`/`remove-app` first read the saved lists from
/// `Response::Status`, so the `Change::UpdateList` they send replaces the whole list with one
/// app added or removed.
fn ask(cmd: Command, client: &mut Client) -> Result<Response, String> {
    let request = match cmd {
        // run answers UninstallCheck before ask (the reply decides its line and exit code).
        Command::Status | Command::Lists | Command::UninstallCheck => Request::GetStatus,
        Command::Quit => Request::Change {
            change: Change::Quit,
        },
        Command::CancelTest { id } => Request::Change {
            change: Change::CancelTest { id },
        },
        Command::Tighten {
            id,
            add_minutes,
            start_now,
        } => Request::Change {
            change: Change::TightenSchedule {
                id,
                start_now,
                add_minutes,
            },
        },
        Command::StartAllowance { schedule_id } => Request::Change {
            change: Change::StartAllowance { schedule_id },
        },
        Command::StopAllowance { schedule_id } => Request::Change {
            change: Change::StopAllowance { schedule_id },
        },
        Command::StartNow { list_id, minutes } => Request::Change {
            change: Change::StartNow {
                list_id,
                minutes,
                id: rand_id(),
            },
        },
        Command::StartTest { list_id, minutes } => Request::Change {
            change: Change::StartTest {
                list_id,
                minutes,
                id: rand_id(),
            },
        },
        Command::CreateList { name, kind, paths } => {
            let mut apps = Vec::new();
            for path in paths {
                match app_entry(&path) {
                    Ok(entry) => apps.push(entry),
                    Err(e) => return Err(format!("cannot read {path}: {e}")),
                }
            }
            Request::Change {
                change: Change::CreateList {
                    list: AppList {
                        id: rand_id(),
                        name,
                        kind,
                        apps,
                    },
                },
            }
        }
        Command::Schedule {
            list_id,
            start,
            end,
            repeat,
            breaks,
        } => Request::Change {
            change: Change::AddSchedule {
                schedule: Schedule {
                    id: rand_id(),
                    list_id,
                    start,
                    end: EndRule::At { end },
                    repeat,
                    breaks,
                    test_mode: false,
                    cancelled: false,
                    allowance_min: None,
                    intention: None,
                },
            },
        },
        Command::RemoveSchedule { id } => Request::Change {
            change: Change::RemoveSchedule { id },
        },
        Command::DeleteList { id } => Request::Change {
            change: Change::DeleteList { id },
        },
        // The pairs change the SAVED settings; every other key keeps its saved value (22 Nov
        // 2026: starting from the defaults reset the owner's other settings).
        Command::Settings(pairs) => {
            let saved = fetch_status(client)?.state.settings;
            Request::Change {
                change: Change::UpdateSettings {
                    settings: saved_settings(saved, pairs)?,
                },
            }
        }
        Command::AddApp { list_id, path } => {
            let status = fetch_status(client)?;
            let Some(mut list) = status.state.lists.into_iter().find(|l| l.id == *list_id) else {
                return Err(format!("the service has no saved list {list_id:?}"));
            };
            let entry = app_of(&path)?;
            // A second add of the same program changes nothing (Windows paths ignore case).
            if !list
                .apps
                .iter()
                .any(|e| e.path.eq_ignore_ascii_case(&entry.path))
            {
                list.apps.push(entry);
            }
            Request::Change {
                change: Change::UpdateList { list },
            }
        }
        Command::RemoveApp { list_id, path } => {
            let status = fetch_status(client)?;
            let Some(mut list) = status.state.lists.into_iter().find(|l| l.id == *list_id) else {
                return Err(format!("the service has no saved list {list_id:?}"));
            };
            list.apps.retain(|e| e.path != *path);
            Request::Change {
                change: Change::UpdateList { list },
            }
        }
    };
    client.call(&request).map_err(|e| e.to_string())
}

fn fetch_status(client: &mut Client) -> Result<ipc::Status, String> {
    match client
        .call(&Request::GetStatus)
        .map_err(|e| e.to_string())?
    {
        Response::Status { status } => Ok(*status),
        other => Err(format!("the service answered {other:?}, expected status")),
    }
}

fn app_of(path: &str) -> Result<lockdown_core::model::AppEntry, String> {
    app_entry(path).map_err(|e| format!("cannot read {path}: {e}"))
}

/// An id of random 16 hex characters, from std only.
fn rand_id() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let mut one = RandomState::new().build_hasher();
    one.write_u128(std::process::id() as u128);
    one.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    );
    let one = one.finish();
    let mut two = RandomState::new().build_hasher();
    two.write_u128(one as u128);
    format!("{:016x}", one ^ two.finish().rotate_left(32))
}

/// Every subcommand, parsed with std only.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Command {
    Status,
    Lists,
    UninstallCheck,
    Quit,
    StartAllowance {
        schedule_id: String,
    },
    StopAllowance {
        schedule_id: String,
    },
    CreateList {
        name: String,
        kind: ListKind,
        paths: Vec<String>,
    },
    AddApp {
        list_id: String,
        path: String,
    },
    RemoveApp {
        list_id: String,
        path: String,
    },
    StartNow {
        list_id: String,
        minutes: u32,
    },
    StartTest {
        list_id: String,
        minutes: u32,
    },
    CancelTest {
        id: String,
    },
    /// `tighten <schedule id> <minutes later> [start-now]` (R18 addendum).
    Tighten {
        id: String,
        add_minutes: u32,
        start_now: bool,
    },
    Schedule {
        list_id: String,
        start: i64,
        end: i64,
        repeat: Option<Repeat>,
        breaks: Option<Breaks>,
    },
    RemoveSchedule {
        id: String,
    },
    DeleteList {
        id: String,
    },
    Settings(Vec<(String, String)>),
}

fn parse(args: &[String]) -> Result<Command, String> {
    fn bad(args: &[String]) -> String {
        match args.first() {
            Some(name) => format!("bad usage of {name:?}: see docs/SPEC.md"),
            None => "bad usage: nothing to do".to_string(),
        }
    }
    let sub = match args.first() {
        Some(sub) => sub.as_str(),
        None => return Err("bad usage: nothing to do".to_string()),
    };
    let rest = &args[1..];
    let no_args = |rest: &[String]| -> Result<(), String> {
        if rest.is_empty() {
            Ok(())
        } else {
            Err(bad(rest))
        }
    };
    let one_word = |rest: &[String], what: &str| -> Result<String, String> {
        match rest {
            [one] => Ok(one.clone()),
            _ => Err(format!("bad usage of {sub:?}: {what} takes one argument")),
        }
    };
    match sub {
        "status" => {
            no_args(rest)?;
            Ok(Command::Status)
        }
        "lists" => {
            no_args(rest)?;
            Ok(Command::Lists)
        }
        "uninstall-check" => {
            no_args(rest)?;
            Ok(Command::UninstallCheck)
        }
        "quit" => {
            no_args(rest)?;
            Ok(Command::Quit)
        }
        "cancel-test" => Ok(Command::CancelTest {
            id: one_word(rest, "the test id")?,
        }),
        "start-allowance" => Ok(Command::StartAllowance {
            schedule_id: one_word(rest, "the schedule id")?,
        }),
        "stop-allowance" => Ok(Command::StopAllowance {
            schedule_id: one_word(rest, "the schedule id")?,
        }),
        "remove-schedule" => Ok(Command::RemoveSchedule {
            id: one_word(rest, "the schedule id")?,
        }),
        "delete-list" => Ok(Command::DeleteList {
            id: one_word(rest, "the list id")?,
        }),
        "add-app" | "remove-app" => {
            if rest.len() != 2 {
                return Err(bad(rest));
            }
            let (list_id, path) = (rest[0].clone(), rest[1].clone());
            if sub == "add-app" {
                Ok(Command::AddApp { list_id, path })
            } else {
                Ok(Command::RemoveApp { list_id, path })
            }
        }
        "tighten" => {
            let start_now = match rest.len() {
                2 => false,
                3 if rest[2] == "start-now" => true,
                _ => return Err(bad(rest)),
            };
            let add_minutes: u32 = rest[1].parse().map_err(|_| bad(rest))?;
            Ok(Command::Tighten {
                id: rest[0].clone(),
                add_minutes,
                start_now,
            })
        }
        "start-now" | "start-test" => {
            if rest.len() != 2 {
                return Err(bad(rest));
            }
            let minutes: u32 = rest[1].parse().map_err(|_| bad(rest))?;
            let (list_id, minutes) = (rest[0].clone(), minutes);
            if sub == "start-now" {
                Ok(Command::StartNow { list_id, minutes })
            } else {
                Ok(Command::StartTest { list_id, minutes })
            }
        }
        "create-list" => {
            if rest.len() < 3 {
                return Err(bad(rest));
            }
            // Owner, 24 Nov 2026: one list, and it is an allow list.
            let kind = match rest[1].as_str() {
                "allow" => ListKind::Allow,
                "block" => {
                    return Err(
                        "Lockdown has one list, and it is an allow list: use allow".to_string(),
                    )
                }
                other => return Err(format!("bad kind {other:?}: use allow")),
            };
            Ok(Command::CreateList {
                name: rest[0].clone(),
                kind,
                paths: rest[2..].to_vec(),
            })
        }
        "schedule" => parse_schedule(rest),
        "settings" => {
            if rest.is_empty() {
                return Err(bad(rest));
            }
            let mut pairs = Vec::new();
            for pair in rest {
                match pair.split_once('=') {
                    Some((key, value)) if !key.is_empty() && !value.is_empty() => {
                        pairs.push((key.to_string(), value.to_string()));
                    }
                    _ => return Err(format!("bad pair {pair:?}: use key=value")),
                }
            }
            Ok(Command::Settings(pairs))
        }
        other => Err(format!("unknown subcommand {other:?}")),
    }
}

/// `schedule <list-id> <start> <end> [--daily | --weekdays 0,2,4] [--until t] [--work N --break M]`.
fn parse_schedule(rest: &[String]) -> Result<Command, String> {
    let bad = || {
        "bad usage of schedule: schedule <list-id> <start> <end> \
        [--daily | --weekdays 0,2,4] [--until yyyy-mm-ddThh:mm] [--work N --break M]"
            .to_string()
    };
    if rest.len() < 3 {
        return Err(bad());
    }
    let list_id = rest[0].clone();
    let start = ist(&rest[1], &bad)?;
    let end = ist(&rest[2], &bad)?;
    let mut daily = false;
    let mut days: Option<Vec<u8>> = None;
    let mut until: Option<i64> = None;
    let mut work: Option<u32> = None;
    let mut pause: Option<u32> = None;
    let mut i = 3;
    while i < rest.len() {
        match rest[i].as_str() {
            "--daily" => daily = true,
            "--weekdays" => {
                let spec = rest.get(i + 1).ok_or_else(bad)?;
                days = Some(weekday_days(spec)?);
                i += 1;
            }
            "--until" => {
                let t = rest.get(i + 1).ok_or_else(bad)?;
                until = Some(ist(t, &bad)?);
                i += 1;
            }
            "--work" => {
                let n = rest.get(i + 1).ok_or_else(bad)?;
                work = Some(parse_minutes(n)?);
                i += 1;
            }
            "--break" => {
                let n = rest.get(i + 1).ok_or_else(bad)?;
                pause = Some(parse_minutes(n)?);
                i += 1;
            }
            other => return Err(format!("unknown flag {other:?}")),
        }
        i += 1;
    }
    // A repeat without a last date would not end; a repeat must carry --until. The reverse, an
    // --until with no repeat, is also refused: the end rule covers both (docs/DECISIONS.md).
    let repeat = if daily {
        Some(Repeat::Daily {
            until: until.ok_or_else(bad)?,
        })
    } else if let Some(days) = days {
        Some(Repeat::Weekdays {
            days,
            until: until.ok_or_else(bad)?,
        })
    } else {
        if until.is_some() {
            return Err(bad());
        }
        None
    };
    let breaks = match (work, pause) {
        (Some(work_min), Some(break_min)) => Some(Breaks {
            work_min,
            break_min,
        }),
        (None, None) => None,
        _ => return Err("--work and --break go together".to_string()),
    };
    Ok(Command::Schedule {
        list_id,
        start,
        end,
        repeat,
        breaks,
    })
}

fn parse_minutes(n: &str) -> Result<u32, String> {
    n.parse()
        .map_err(|_| format!("bad minutes {n:?}: use a number"))
}

fn weekday_days(spec: &str) -> Result<Vec<u8>, String> {
    let mut days = Vec::new();
    for part in spec.split(',') {
        let day: u8 = part
            .trim()
            .parse()
            .map_err(|_| format!("bad weekday {part:?}: use 0..=6 (0 = Monday)"))?;
        if day > 6 {
            return Err(format!("weekday {day} is not 0..=6"));
        }
        if !days.contains(&day) {
            days.push(day);
        }
    }
    if days.is_empty() {
        return Err("no weekday given".to_string());
    }
    Ok(days)
}

/// Days since 1970-01-01 (Howard Hinnant's civil-from-days, std only).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `yyyy-mm-ddThh:mm` in IST (+05:30, no DST) to Unix milliseconds:
/// `days_from_civil*86400000 + h*3600000 + m*60000 - 19800000`.
fn ist(s: &str, bad: &dyn Fn() -> String) -> Result<i64, String> {
    fn field(s: &str, from: usize, to: usize) -> Result<i64, ()> {
        s.get(from..to)
            .ok_or(())
            .and_then(|t| t.parse().map_err(|_| ()))
    }
    let ok = s.len() == 16
        && s.as_bytes()[4] == b'-'
        && s.as_bytes()[7] == b'-'
        && s.as_bytes()[10] == b'T'
        && s.as_bytes()[13] == b':';
    if !ok {
        return Err(bad());
    }
    let (year, month, day, hour, minute) = match (
        field(s, 0, 4),
        field(s, 5, 7),
        field(s, 8, 10),
        field(s, 11, 13),
        field(s, 14, 16),
    ) {
        (Ok(year), Ok(month), Ok(day), Ok(hour), Ok(minute)) => (year, month, day, hour, minute),
        _ => return Err(bad()),
    };
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 {
        return Err(bad());
    }
    Ok(
        days_from_civil(year, month, day) * 86_400_000 + hour * 3_600_000 + minute * 60_000
            - lockdown_core::IST_OFFSET_MS,
    )
}

/// The `uninstall-check` outcome for one status: the line an uninstall script prints, and
/// the exit code: 3 while locked, 0 when not (R22). Pure, so the exact words carry tests.
fn uninstall_check_reply(locked: bool) -> (i32, &'static str) {
    if locked {
        (3, "locked: a block is active or scheduled")
    } else {
        (0, "not locked")
    }
}

/// `uninstall-check`: one short line on stdout, never the whole status JSON, and its exit
/// code for the package's prerm: 3 while locked, 0 when not, 4 on any pipe failure (R22).
fn uninstall_check(mut client: Client) -> i32 {
    match fetch_status(&mut client) {
        Ok(status) => {
            let (code, line) = uninstall_check_reply(status.locked);
            println!("{line}");
            code
        }
        Err(e) => {
            eprintln!("lockdownctl: {e}");
            4
        }
    }
}

/// Turn `key=value` pairs into one full `Settings`: every key of docs/SPEC.md, or bad usage.
fn saved_settings(saved: Settings, pairs: Vec<(String, String)>) -> Result<Settings, String> {
    fn flag(key: &str, value: &str) -> Result<bool, String> {
        match value {
            "true" => Ok(true),
            "false" => Ok(false),
            other => Err(format!(
                "bad value {other:?} for {key:?}: use true or false"
            )),
        }
    }
    let mut settings = saved;
    for (key, value) in pairs {
        match key.as_str() {
            "use_24h" => settings.use_24h = flag(&key, &value)?,
            "block_task_manager" => settings.block_task_manager = flag(&key, &value)?,
            "block_settings" => settings.block_settings = flag(&key, &value)?,
            "action" => {
                settings.action = match value.as_str() {
                    "minimize" => BlockAction::Minimize,
                    "close" => BlockAction::Close,
                    other => return Err(format!("bad action {other:?}: use minimize or close")),
                }
            }
            "notify_block_start" => settings.notify_block_start = flag(&key, &value)?,
            "notify_break_start" => settings.notify_break_start = flag(&key, &value)?,
            "notify_break_end" => settings.notify_break_end = flag(&key, &value)?,
            "notify_block_end" => settings.notify_block_end = flag(&key, &value)?,
            "protection_on" => settings.protection_on = flag(&key, &value)?,
            "notify_app_blocked" => settings.notify_app_blocked = flag(&key, &value)?,
            other => return Err(format!("unknown key {other:?}")),
        }
    }
    Ok(settings)
}

#[cfg(test)]
mod tests {
    use super::{parse, saved_settings, uninstall_check_reply, Command};
    use lockdown_core::model::{BlockAction, ListKind, Repeat, Settings};

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn delete_list_parses_one_id() {
        assert_eq!(
            parse(&args(&["delete-list", "lst1"])).expect("delete-list"),
            Command::DeleteList {
                id: "lst1".to_string()
            }
        );
        assert!(parse(&args(&["delete-list"])).is_err());
        assert!(parse(&args(&["delete-list", "a", "b"])).is_err());
    }

    #[test]
    fn r34_status_and_lists_parse() {
        assert_eq!(parse(&args(&["status"])).expect("status"), Command::Status);
        assert_eq!(parse(&args(&["lists"])).expect("lists"), Command::Lists);
    }

    #[test]
    fn r34_create_list_parses() {
        let cmd = parse(&args(&[
            "create-list",
            "Games",
            "allow",
            "C:/a/my game.exe",
            "C:/b/second.exe",
        ]))
        .expect("create-list");
        let Command::CreateList { name, kind, paths } = cmd else {
            panic!("expected create-list");
        };
        assert_eq!(name, "Games");
        assert_eq!(kind, ListKind::Allow);
        assert_eq!(paths, vec!["C:/a/my game.exe", "C:/b/second.exe"]);
        // Owner, 24 Nov 2026: no block lists.
        assert!(parse(&args(&["create-list", "Code", "block", "/usr/bin/code"])).is_err());
        assert!(parse(&args(&["create-list", "Games", "maybe", "/a"])).is_err());
        assert!(parse(&args(&["create-list", "Games", "allow"])).is_err());
    }

    #[test]
    fn r34_app_moves_parse() {
        let cmd = parse(&args(&["add-app", "lst1", "/usr/bin/code"])).expect("add-app");
        let Command::AddApp { list_id, path } = cmd else {
            panic!("expected add-app");
        };
        assert_eq!(list_id, "lst1");
        assert_eq!(path, "/usr/bin/code");
        let cmd = parse(&args(&["remove-app", "lst1", "C:/x/e.exe"])).expect("remove-app");
        let Command::RemoveApp { list_id, path } = cmd else {
            panic!("expected remove-app");
        };
        assert_eq!(list_id, "lst1");
        assert_eq!(path, "C:/x/e.exe");
    }

    #[test]
    fn r34_start_and_cancel_parse() {
        let cmd = parse(&args(&["start-now", "games", "25"])).expect("start-now");
        let Command::StartNow { list_id, minutes } = cmd else {
            panic!("expected start-now");
        };
        assert_eq!(list_id, "games");
        assert_eq!(minutes, 25);
        let cmd = parse(&args(&["start-test", "games", "7"])).expect("start-test");
        let Command::StartTest { list_id, minutes } = cmd else {
            panic!("expected start-test");
        };
        assert_eq!(list_id, "games");
        assert_eq!(minutes, 7);
        let cmd = parse(&args(&["cancel-test", "deadbeef"])).expect("cancel-test");
        let Command::CancelTest { id } = cmd else {
            panic!("expected cancel-test");
        };
        assert_eq!(id, "deadbeef");
        assert!(parse(&args(&["start-now", "games", "x"])).is_err());
        let Command::Tighten {
            id,
            add_minutes,
            start_now,
        } = parse(&args(&["tighten", "s1", "15", "start-now"])).expect("tighten")
        else {
            panic!("expected tighten");
        };
        assert_eq!((id.as_str(), add_minutes, start_now), ("s1", 15, true));
        assert!(parse(&args(&["tighten", "s1"])).is_err());
        assert!(parse(&args(&["tighten", "s1", "15", "later"])).is_err());
    }

    #[test]
    fn r34_schedule_parses() {
        let cmd = parse(&args(&[
            "schedule",
            "games",
            "2026-11-24T09:00",
            "2026-11-24T17:30",
        ]))
        .expect("schedule");
        let Command::Schedule {
            list_id,
            start,
            end,
            repeat,
            breaks,
        } = cmd
        else {
            panic!("expected schedule");
        };
        assert_eq!(list_id, "games");
        assert_eq!(start, 1_795_491_000_000);
        assert_eq!(end, 1_795_521_600_000);
        assert_eq!(repeat, None);
        assert_eq!(breaks, None);
        let cmd = parse(&args(&[
            "schedule",
            "g2",
            "2026-11-24T06:00",
            "2026-11-24T10:00",
            "--daily",
            "--until",
            "2026-12-31T10:00",
            "--work",
            "45",
            "--break",
            "15",
        ]))
        .expect("schedule daily");
        let Command::Schedule { repeat, breaks, .. } = cmd else {
            panic!("expected schedule");
        };
        assert_eq!(
            repeat,
            Some(Repeat::Daily {
                until: 1_798_691_400_000
            })
        );
        assert_eq!(
            breaks,
            Some(lockdown_core::model::Breaks {
                work_min: 45,
                break_min: 15
            })
        );
        let cmd = parse(&args(&[
            "schedule",
            "g3",
            "2026-11-24T06:00",
            "2026-11-24T10:00",
            "--weekdays",
            "0,2,4",
            "--until",
            "2026-12-31T10:00",
        ]))
        .expect("schedule weekdays");
        let Command::Schedule { repeat, .. } = cmd else {
            panic!("expected schedule");
        };
        assert_eq!(
            repeat,
            Some(Repeat::Weekdays {
                days: vec![0, 2, 4],
                until: 1_798_691_400_000
            })
        );
        // A repeat without --until, an --until with no repeat, and --work without --break are
        // bad usage (docs/DECISIONS.md).
        assert!(parse(&args(&[
            "schedule",
            "g",
            "2026-11-24T06:00",
            "2026-11-24T10:00",
            "--daily"
        ]))
        .is_err());
        assert!(parse(&args(&[
            "schedule",
            "g",
            "2026-11-24T06:00",
            "2026-11-24T10:00",
            "--until",
            "2026-12-31T10:00"
        ]))
        .is_err());
        assert!(parse(&args(&[
            "schedule",
            "g",
            "2026-11-24T06:00",
            "2026-11-24T10:00",
            "--work",
            "45"
        ]))
        .is_err());
    }

    #[test]
    fn r34_settings_parse() {
        let cmd = parse(&args(&[
            "settings",
            "use_24h=true",
            "action=minimize",
            "protection_on=false",
        ]))
        .expect("settings");
        let Command::Settings(pairs) = cmd else {
            panic!("expected settings");
        };
        // The saved settings differ from the defaults in every key the pairs leave alone.
        let saved = Settings {
            use_24h: false,
            block_task_manager: false,
            block_settings: false,
            notify_block_start: false,
            notify_app_blocked: false,
            ..Settings::default()
        };
        let settings = saved_settings(saved.clone(), pairs).expect("settings keys");
        assert!(settings.use_24h);
        assert_eq!(settings.action, BlockAction::Minimize);
        assert!(!settings.protection_on);
        // Untouched keys keep their SAVED values, not the defaults (22 Nov 2026: a one-key
        // change reset the owner's Task Manager, Settings and notice switches).
        assert!(!settings.block_task_manager);
        assert!(!settings.block_settings);
        assert!(!settings.notify_block_start);
        assert!(!settings.notify_app_blocked);
        assert_eq!(settings.chrome_allowed, saved.chrome_allowed);
        let pairs = match parse(&args(&["settings", "notify_app_blocked=true"])) {
            Ok(Command::Settings(pairs)) => pairs,
            other => panic!("expected settings pairs, got {other:?}"),
        };
        assert!(
            saved_settings(saved, pairs)
                .expect("notify_app_blocked is a key")
                .notify_app_blocked
        );
        // `parse` only splits the pairs; the mapping refuses a bad action and a bad value.
        let pairs = match parse(&args(&["settings", "action=shut"])) {
            Ok(Command::Settings(pairs)) => pairs,
            other => panic!("expected settings pairs, got {other:?}"),
        };
        let err = saved_settings(Settings::default(), pairs).expect_err("bad action");
        assert!(err.contains("use minimize or close"));
        let pairs = match parse(&args(&["settings", "use_24h=kind"])) {
            Ok(Command::Settings(pairs)) => pairs,
            other => panic!("expected settings pairs, got {other:?}"),
        };
        let err = saved_settings(Settings::default(), pairs).expect_err("bad value");
        assert!(err.contains("use true or false"));
        assert!(parse(&args(&["settings"])).is_err());
    }

    /// Part 5: `uninstall-check` prints one short line and exits 3 while a block is active
    /// or scheduled, 0 when not, never the whole status JSON which misled a test.
    #[test]
    fn part5_uninstall_check_lines() {
        assert_eq!(
            uninstall_check_reply(true),
            (3, "locked: a block is active or scheduled")
        );
        assert_eq!(uninstall_check_reply(false), (0, "not locked"));
    }

    #[test]
    fn r34_quit_and_uninstall_check_parse() {
        assert_eq!(parse(&args(&["quit"])).expect("quit"), Command::Quit);
        assert_eq!(
            parse(&args(&["uninstall-check"])).expect("uninstall-check"),
            Command::UninstallCheck
        );
    }

    #[test]
    fn r34_bad_usage_and_unknown_are_refused() {
        assert!(parse(&[]).is_err());
        assert!(parse(&args(&["nope"])).is_err());
        assert!(parse(&args(&["status", "extra"])).is_err());
        assert!(parse(&args(&["start-now", "games"])).is_err());
        assert!(parse(&args(&["start-now", "games", "x"])).is_err());
        assert!(parse(&args(&["cancel-test"])).is_err());
    }
}
