//! Allowance breaks (Micromanager parity): the owner may spend `allowance_min` minutes of free
//! time in each occurrence of a block, in pieces, by asking for it. Nothing may give back
//! time, stretch the budget, or pause another block.

use lockdown_core::lock::{self, Change, LockError};
use lockdown_core::model::{
    AppList, Breaks, EndRule, ListKind, Millis, Os, Repeat, Schedule, Settings, State,
};
use lockdown_core::policy::{enforcing_lists, PolicyInput};
use lockdown_core::schedule::{self, ScheduleError};

const MIN: Millis = 60_000;
const DAY: Millis = 86_400_000;
const T: Millis = 1_795_400_000_000;
const BOOT: &str = "boot-1";

fn list(id: &str) -> AppList {
    AppList {
        id: id.to_string(),
        name: id.to_string(),
        kind: ListKind::Block,
        apps: Vec::new(),
    }
}

fn sched(id: &str, list_id: &str, start: Millis, end: Millis, allowance: Option<u32>) -> Schedule {
    Schedule {
        id: id.to_string(),
        list_id: list_id.to_string(),
        start,
        end: EndRule::At { end },
        repeat: None,
        breaks: None,
        test_mode: false,
        cancelled: false,
        allowance_min: allowance,
        intention: None,
    }
}

fn state_with(schedules: Vec<Schedule>) -> State {
    State {
        generation: 0,
        settings: Settings::default(),
        lists: vec![list("games"), list("social")],
        schedules,
        recent: Vec::new(),
        last_trusted: None,
        allowance_use: Vec::new(),
    }
}

/// A one-hour block from T with a 10-minute allowance, already saved.
fn running() -> State {
    state_with(vec![sched("s1", "games", T, T + 60 * MIN, Some(10))])
}

fn start(state: &mut State, now: Millis) -> Result<(), LockError> {
    lock::apply(
        state,
        Change::StartAllowance {
            schedule_id: "s1".to_string(),
        },
        Some(now),
        BOOT,
    )
}

fn stop(state: &mut State, now: Option<Millis>) -> Result<(), LockError> {
    lock::apply(
        state,
        Change::StopAllowance {
            schedule_id: "s1".to_string(),
        },
        now,
        BOOT,
    )
}

/// The ids of the lists enforcing at `now` (`None`: trusted time unknown).
fn enforcing(state: &State, now: Option<Millis>) -> Vec<String> {
    let input = PolicyInput {
        state,
        now,
        boot_id: BOOT,
        os: Os::Windows,
        install_dir: "",
        windows_dir: lockdown_core::model::DEFAULT_WINDOWS_DIR,
        chrome_hashes: &[],
        host_hashes: &[],
    };
    enforcing_lists(&input)
        .iter()
        .map(|l| l.id.clone())
        .collect()
}

#[test]
fn a_running_piece_pauses_the_block_and_stop_resumes_it() {
    let mut s = running();
    assert_eq!(enforcing(&s, Some(T + 5 * MIN)), vec!["games"]);
    start(&mut s, T + 5 * MIN).unwrap();
    assert!(enforcing(&s, Some(T + 6 * MIN)).is_empty());
    stop(&mut s, Some(T + 8 * MIN)).unwrap();
    assert_eq!(enforcing(&s, Some(T + 8 * MIN)), vec!["games"]);
    assert_eq!(s.allowance_use[0].used_ms, (3 * MIN) as u64);
    assert!(s.allowance_use[0].running_since.is_none());
}

#[test]
fn the_budget_splits_into_pieces_and_then_is_used_up() {
    let mut s = running();
    start(&mut s, T + 5 * MIN).unwrap();
    stop(&mut s, Some(T + 9 * MIN)).unwrap(); // 4 used
    start(&mut s, T + 20 * MIN).unwrap();
    // 6 minutes left: at +25 the piece still runs, at +26 it is used up and enforces again.
    assert!(enforcing(&s, Some(T + 25 * MIN + 59_000)).is_empty());
    assert_eq!(enforcing(&s, Some(T + 26 * MIN)), vec!["games"]);
    stop(&mut s, Some(T + 40 * MIN)).unwrap();
    assert_eq!(
        s.allowance_use[0].used_ms,
        (10 * MIN) as u64,
        "capped at the budget"
    );
    assert!(matches!(
        start(&mut s, T + 41 * MIN),
        Err(LockError::Invalid(m)) if m.contains("used up")
    ));
}

#[test]
fn start_is_allowed_while_locked_and_the_block_stays_locked() {
    let mut s = running();
    assert!(lock::is_locked(&s, Some(T + MIN), BOOT));
    start(&mut s, T + MIN).unwrap();
    assert!(lock::is_locked(&s, Some(T + 2 * MIN), BOOT));
    for change in [Change::Quit, Change::Uninstall] {
        assert_eq!(
            lock::apply(&mut s, change, Some(T + 2 * MIN), BOOT),
            Err(LockError::Permanent)
        );
    }
}

#[test]
fn start_is_refused_outside_the_block_and_without_time() {
    let mut s = running();
    assert!(start(&mut s, T - MIN).is_err(), "before the block");
    assert!(start(&mut s, T + 61 * MIN).is_err(), "after the block");
    let r = lock::apply(
        &mut s,
        Change::StartAllowance {
            schedule_id: "s1".to_string(),
        },
        None,
        BOOT,
    );
    assert!(matches!(r, Err(LockError::Invalid(m)) if m.contains("trusted time")));
    assert!(s.allowance_use.is_empty());
}

#[test]
fn start_twice_is_refused() {
    let mut s = running();
    start(&mut s, T + MIN).unwrap();
    assert!(
        matches!(start(&mut s, T + 2 * MIN), Err(LockError::Invalid(m)) if m.contains("already"))
    );
}

#[test]
fn start_is_refused_for_a_block_with_no_allowance() {
    let mut s = state_with(vec![sched("s1", "games", T, T + 60 * MIN, None)]);
    assert!(start(&mut s, T + MIN).is_err());
    assert_eq!(enforcing(&s, Some(T + 2 * MIN)), vec!["games"]);
}

#[test]
fn unknown_time_enforces_even_with_a_running_piece() {
    let mut s = running();
    start(&mut s, T + MIN).unwrap();
    assert_eq!(enforcing(&s, None), vec!["games"]);
}

#[test]
fn stop_with_unknown_time_counts_the_whole_budget() {
    let mut s = running();
    start(&mut s, T + MIN).unwrap();
    stop(&mut s, None).unwrap();
    assert_eq!(s.allowance_use[0].used_ms, (10 * MIN) as u64);
    assert!(start(&mut s, T + 3 * MIN).is_err(), "nothing is given back");
}

#[test]
fn stop_is_always_ok_even_with_nothing_running() {
    let mut s = running();
    stop(&mut s, Some(T + MIN)).unwrap();
    let r = lock::apply(
        &mut s,
        Change::StopAllowance {
            schedule_id: "nope".to_string(),
        },
        Some(T + MIN),
        BOOT,
    );
    assert_eq!(r, Ok(()));
}

#[test]
fn a_piece_pauses_only_its_own_block() {
    // Another block on the same list keeps enforcing (the stricter union, R17).
    let mut s = state_with(vec![
        sched("s1", "games", T, T + 60 * MIN, Some(10)),
        sched("s2", "games", T, T + 60 * MIN, None),
        sched("s3", "social", T, T + 60 * MIN, None),
    ]);
    start(&mut s, T + MIN).unwrap();
    let mut on = enforcing(&s, Some(T + 2 * MIN));
    on.sort();
    assert_eq!(on, vec!["games", "social"]);
}

#[test]
fn each_repeat_occurrence_gets_a_fresh_budget() {
    let mut daily = sched("s1", "games", T, T + 60 * MIN, Some(10));
    daily.repeat = Some(Repeat::Daily { until: T + 3 * DAY });
    let mut s = state_with(vec![daily]);
    start(&mut s, T + MIN).unwrap();
    stop(&mut s, Some(T + 11 * MIN)).unwrap();
    assert!(start(&mut s, T + 20 * MIN).is_err(), "day 1 used up");
    start(&mut s, T + DAY + MIN).unwrap();
    assert!(
        enforcing(&s, Some(T + DAY + 2 * MIN)).is_empty(),
        "day 2 has its own budget"
    );
}

#[test]
fn a_piece_saved_and_reloaded_still_counts_its_elapsed_time() {
    let mut s = running();
    start(&mut s, T + MIN).unwrap();
    let text = serde_json::to_string(&s).unwrap();
    let back: State = serde_json::from_str(&text).unwrap();
    // 10 minutes after the start the piece is used up, reload or not.
    assert!(enforcing(&back, Some(T + 10 * MIN)).is_empty());
    assert_eq!(enforcing(&back, Some(T + 11 * MIN)), vec!["games"]);
}

#[test]
fn validation_rules() {
    let ok = sched("a", "games", T, T + 60 * MIN, Some(10));
    assert_eq!(schedule::validate(&ok, true), Ok(()));

    let zero = sched("a", "games", T, T + 60 * MIN, Some(0));
    assert_eq!(
        schedule::validate(&zero, true),
        Err(ScheduleError::BadAllowance)
    );

    let too_long = sched("a", "games", T, T + 60 * MIN, Some(61));
    assert_eq!(
        schedule::validate(&too_long, true),
        Err(ScheduleError::BadAllowance)
    );

    // Owner, 23 Nov 2026: 3 locked to 1 free. A 4-hour block takes 60 minutes, not 61, and
    // a 1-hour block takes 15, not 16.
    let four_h = sched("a", "games", T, T + 240 * MIN, Some(60));
    assert_eq!(schedule::validate(&four_h, true), Ok(()));
    let four_h_over = sched("a", "games", T, T + 240 * MIN, Some(61));
    assert_eq!(
        schedule::validate(&four_h_over, true),
        Err(ScheduleError::BadAllowance)
    );
    let one_h = sched("a", "games", T, T + 60 * MIN, Some(15));
    assert_eq!(schedule::validate(&one_h, true), Ok(()));
    let one_h_over = sched("a", "games", T, T + 60 * MIN, Some(16));
    assert_eq!(
        schedule::validate(&one_h_over, true),
        Err(ScheduleError::BadAllowance)
    );
    assert_eq!(schedule::max_allowance_min(240), 60);
    assert_eq!(schedule::max_allowance_min(7 * 60), 105);

    let over_day = sched("a", "games", T, T + 2 * DAY, Some(1441));
    assert_eq!(
        schedule::validate(&over_day, true),
        Err(ScheduleError::BadAllowance)
    );

    let mut with_breaks = sched("a", "games", T, T + 60 * MIN, Some(10));
    with_breaks.breaks = Some(Breaks {
        work_min: 25,
        break_min: 5,
    });
    assert_eq!(
        schedule::validate(&with_breaks, true),
        Err(ScheduleError::BreaksAndAllowance)
    );

    let mut test = sched("a", "games", T, T + 5 * MIN, Some(1));
    test.test_mode = true;
    assert_eq!(
        schedule::validate(&test, true),
        Err(ScheduleError::TestAllowance)
    );

    let restart = Schedule {
        end: EndRule::UntilRestart {
            boot_id: BOOT.to_string(),
        },
        ..sched("a", "games", T, T, Some(30))
    };
    assert_eq!(
        schedule::validate(&restart, true),
        Err(ScheduleError::UntilRestartGone)
    );
}

#[test]
fn add_schedule_refuses_a_bad_allowance() {
    let mut s = state_with(Vec::new());
    let mut bad = sched("n1", "games", T + MIN, T + 30 * MIN, Some(45));
    bad.allowance_min = Some(45);
    let r = lock::apply(&mut s, Change::AddSchedule { schedule: bad }, Some(T), BOOT);
    assert!(r.is_err());
    assert!(s.schedules.is_empty());
}

#[test]
fn a_stored_bad_budget_enforces() {
    // A state edited by hand with an out-of-bounds budget never pauses the block.
    let mut s = state_with(vec![sched("s1", "games", T, T + 60 * MIN, Some(5000))]);
    s.allowance_use.push(lockdown_core::model::AllowanceUse {
        schedule_id: "s1".to_string(),
        occurrence_start: T,
        used_ms: 0,
        running_since: Some(T + MIN),
    });
    assert_eq!(enforcing(&s, Some(T + 2 * MIN)), vec!["games"]);
}
