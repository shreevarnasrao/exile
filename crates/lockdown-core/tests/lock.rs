//! Core tests for the lock: R14, R18, R20, R21, R22, R28, R31.
//!
//! The only edit of a saved schedule is `TightenSchedule` (R18 addendum), which can only make
//! a one-time block start sooner or end later.

use lockdown_core::lock::{self, Change, LockError};
use lockdown_core::model::{
    AppEntry, AppList, BlockAction, EndRule, ListKind, Millis, Repeat, Schedule, Settings, State,
};
use lockdown_core::schedule;

const MIN: Millis = 60_000;
const DAY: Millis = 86_400_000;
const T: Millis = 1_795_400_000_000;
const BOOT: &str = "boot-1";
const CHROME_A: &str = "C:/Program Files/Google/Chrome/Application/chrome.exe";
const CHROME_B: &str = "C:/Users/shree/AppData/Local/Google/Chrome Beta/chrome.exe";

fn app(path: &str) -> AppEntry {
    AppEntry {
        path: path.to_string(),
        name: path.rsplit(['/', '\\']).next().unwrap_or(path).to_string(),
        original_filename: None,
        product_name: None,
        sha256: None,
        size: None,
        signer: None,
    }
}

fn list(id: &str, name: &str, kind: ListKind, paths: &[&str]) -> AppList {
    AppList {
        id: id.to_string(),
        name: name.to_string(),
        kind,
        apps: paths.iter().map(|p| app(p)).collect(),
    }
}

fn sched(id: &str, list_id: &str, start: Millis, end: Millis) -> Schedule {
    Schedule {
        id: id.to_string(),
        list_id: list_id.to_string(),
        start,
        end: EndRule::At { end },
        repeat: None,
        breaks: None,
        test_mode: false,
        cancelled: false,
        allowance_min: None,
        intention: None,
    }
}

/// The one allow list (owner, 24 Nov 2026), no schedules, generation 0.
fn base_state() -> State {
    State {
        generation: 0,
        settings: Settings::default(),
        lists: vec![list(
            "allow",
            "Coding",
            ListKind::Allow,
            &["C:/Tools/code.exe", "C:/Tools/git.exe"],
        )],
        schedules: Vec::new(),
        recent: Vec::new(),
        last_trusted: None,
        allowance_use: Vec::new(),
    }
}

/// Locked by a block that is running right now.
fn active_locked() -> State {
    let mut state = base_state();
    assert_eq!(
        lock::apply(
            &mut state,
            Change::StartNow {
                list_id: "allow".to_string(),
                minutes: 30,
                id: "now".to_string()
            },
            Some(T),
            BOOT
        ),
        Ok(())
    );
    state
}

/// Locked by a schedule that only starts later.
fn future_locked() -> State {
    let mut state = base_state();
    assert_eq!(
        lock::apply(
            &mut state,
            Change::AddSchedule {
                schedule: sched("later", "allow", T + 10 * MIN, T + 40 * MIN)
            },
            Some(T),
            BOOT
        ),
        Ok(())
    );
    state
}

#[test]
fn r18_saved_schedule_is_fixed() {
    let mut state = base_state();
    let future = sched("future", "allow", T + 10 * MIN, T + 40 * MIN);
    let active = sched("active", "allow", T - 5 * MIN, T + 20 * MIN);
    let mut repeat = sched("repeat", "allow", T, T + 60 * MIN);
    repeat.repeat = Some(Repeat::Daily { until: T + 2 * DAY });
    for s in [&future, &active, &repeat] {
        assert_eq!(
            lock::apply(
                &mut state,
                Change::AddSchedule {
                    schedule: s.clone()
                },
                Some(T),
                BOOT
            ),
            Ok(())
        );
    }
    // A future, an active and a repeating schedule are fixed until they end. Unknown trusted
    // time (now None) is fail closed for an At-rule schedule.
    for now in [Some(T), None] {
        for id in ["future", "active", "repeat"] {
            assert_eq!(
                lock::apply(
                    &mut state,
                    Change::RemoveSchedule { id: id.to_string() },
                    now,
                    BOOT
                ),
                Err(LockError::ScheduleFixed)
            );
        }
    }
    assert_eq!(state.schedules.len(), 3);
    // After each has ended, removal works.
    assert_eq!(
        lock::apply(
            &mut state,
            Change::RemoveSchedule {
                id: "active".to_string()
            },
            Some(T + 20 * MIN),
            BOOT
        ),
        Ok(())
    );
    assert_eq!(
        lock::apply(
            &mut state,
            Change::RemoveSchedule {
                id: "future".to_string()
            },
            Some(T + 40 * MIN),
            BOOT
        ),
        Ok(())
    );
    // The last daily occurrence ends one hour after its start on the second day.
    let last_end = T + DAY + 60 * MIN;
    assert!(
        !schedule::has_ended(&repeat, last_end - 1, BOOT),
        "the repeating schedule is still running a minute earlier"
    );
    assert_eq!(
        lock::apply(
            &mut state,
            Change::RemoveSchedule {
                id: "repeat".to_string()
            },
            Some(last_end),
            BOOT
        ),
        Ok(())
    );
    assert!(state.schedules.is_empty());

    // With trusted time unknown, an UntilRestart end on an older boot is provably over; on the
    // current boot it is not (fail closed, R26, R27).
    let past_boot = Schedule {
        end: EndRule::UntilRestart {
            boot_id: "old-boot".to_string(),
        },
        ..sched("past", "allow", T, T)
    };
    let this_boot = Schedule {
        end: EndRule::UntilRestart {
            boot_id: BOOT.to_string(),
        },
        ..sched("cur", "allow", T, T)
    };
    let mut probe = base_state();
    assert!(!lock::is_locked(&probe, None, BOOT));
    // Owner, 23 Nov 2026: no new Until-restart schedule is saved, so these stand for ones
    // stored before the change; the lock still judges them as before.
    assert!(lock::apply(
        &mut probe,
        Change::AddSchedule {
            schedule: past_boot.clone()
        },
        None,
        BOOT
    )
    .is_err());
    probe.schedules.push(past_boot);
    assert!(!lock::is_locked(&probe, None, BOOT));
    assert_eq!(
        lock::apply(
            &mut probe,
            Change::RemoveSchedule {
                id: "past".to_string()
            },
            None,
            BOOT
        ),
        Ok(())
    );
    probe.schedules.push(this_boot);
    assert!(lock::is_locked(&probe, Some(T), BOOT));
    assert!(lock::is_locked(&probe, None, BOOT));
    assert_eq!(
        lock::apply(
            &mut probe,
            Change::RemoveSchedule {
                id: "cur".to_string()
            },
            None,
            BOOT
        ),
        Err(LockError::ScheduleFixed)
    );
    // After the restart (the boot id differs) the block has ended and the schedule can go.
    assert_eq!(
        lock::apply(
            &mut probe,
            Change::RemoveSchedule {
                id: "cur".to_string()
            },
            Some(T),
            "next-boot"
        ),
        Ok(())
    );
    assert!(!lock::is_locked(&probe, None, BOOT));
}

#[test]
fn r20_stricter_only() {
    let mut state = base_state();
    assert_eq!(
        lock::apply(
            &mut state,
            Change::StartNow {
                list_id: "allow".to_string(),
                minutes: 30,
                id: "now".to_string()
            },
            Some(T),
            BOOT
        ),
        Ok(())
    );
    assert_eq!(
        lock::apply(
            &mut state,
            Change::AddSchedule {
                schedule: sched("later", "allow", T + 10 * MIN, T + 30 * MIN)
            },
            Some(T),
            BOOT
        ),
        Ok(())
    );
    assert!(lock::is_locked(&state, Some(T), BOOT));

    // In use: a smaller allowlist (stricter) passes, a larger one fails.
    assert_eq!(
        lock::apply(
            &mut state,
            Change::UpdateList {
                list: list("allow", "Coding", ListKind::Allow, &["C:/Tools/code.exe"])
            },
            Some(T),
            BOOT
        ),
        Ok(())
    );
    assert_eq!(
        lock::apply(
            &mut state,
            Change::UpdateList {
                list: list(
                    "allow",
                    "Coding",
                    ListKind::Allow,
                    &[
                        "C:/Tools/code.exe",
                        "C:/Tools/git.exe",
                        "C:/Tools/browser.exe"
                    ]
                )
            },
            Some(T),
            BOOT
        ),
        Err(LockError::Locked)
    );
    // In use: the kind may not change, and a block list is never allowed (24 Nov 2026).
    assert!(lock::apply(
        &mut state,
        Change::UpdateList {
            list: list("allow", "Coding", ListKind::Block, &["C:/Tools/code.exe"])
        },
        Some(T),
        BOOT
    )
    .is_err());
    // In use: a name change is allowed.
    assert_eq!(
        lock::apply(
            &mut state,
            Change::UpdateList {
                list: list(
                    "allow",
                    "Coding evening",
                    ListKind::Allow,
                    &["C:/Tools/code.exe"]
                )
            },
            Some(T),
            BOOT
        ),
        Ok(())
    );
    // A list in use cannot be deleted.
    assert_eq!(
        lock::apply(
            &mut state,
            Change::DeleteList {
                id: "allow".to_string()
            },
            Some(T),
            BOOT
        ),
        Err(LockError::Locked)
    );
    assert_eq!(
        state
            .lists
            .iter()
            .map(|l| l.id.as_str())
            .collect::<Vec<_>>(),
        vec!["allow"]
    );
}

/// Owner, 24 Nov 2026: one list, and it is an allow list. A second list and a block list are
/// refused, locked or not; only the Health check's hidden list may stand beside it, and no
/// real block runs on that one.
#[test]
fn one_allow_list_only() {
    let mut state = base_state();
    for kind in [ListKind::Allow, ListKind::Block] {
        assert_eq!(
            lock::apply(
                &mut state,
                Change::CreateList {
                    list: list("second", "Second", kind, &["C:/Web/chrome.exe"])
                },
                Some(T),
                BOOT
            ),
            Err(LockError::Invalid(
                "Lockdown has one list, and it is an allow list. Edit that list on Lists."
                    .to_string()
            ))
        );
    }
    assert!(lock::apply(
        &mut state,
        Change::UpdateList {
            list: list("allow", "Coding", ListKind::Block, &[])
        },
        Some(T),
        BOOT
    )
    .is_err());
    // The Health check's list may exist, but a real block never runs on it.
    assert_eq!(
        lock::apply(
            &mut state,
            Change::CreateList {
                list: list(
                    "check-1",
                    "Lockdown self-check",
                    ListKind::Block,
                    &["C:/x.exe"]
                )
            },
            Some(T),
            BOOT
        ),
        Ok(())
    );
    for change in [
        Change::StartNow {
            list_id: "check-1".to_string(),
            minutes: 30,
            id: "n1".to_string(),
        },
        Change::AddSchedule {
            schedule: sched("s1", "check-1", T + MIN, T + 31 * MIN),
        },
    ] {
        assert_eq!(
            lock::apply(&mut state, change, Some(T), BOOT),
            Err(LockError::Invalid(
                "a block runs only on your allow list".to_string()
            ))
        );
    }
    // A block list left in an old state file cannot carry a real block either.
    state.lists.push(list(
        "old",
        "Games",
        ListKind::Block,
        &["C:/Games/game.exe"],
    ));
    assert!(lock::apply(
        &mut state,
        Change::StartNow {
            list_id: "old".to_string(),
            minutes: 30,
            id: "n2".to_string(),
        },
        Some(T),
        BOOT
    )
    .is_err());
    // With the one list gone (nothing uses it), a new one may be made.
    let mut fresh = base_state();
    assert_eq!(
        lock::apply(
            &mut fresh,
            Change::DeleteList {
                id: "allow".to_string()
            },
            Some(T),
            BOOT
        ),
        Ok(())
    );
    assert_eq!(
        lock::apply(
            &mut fresh,
            Change::CreateList {
                list: list("new", "Study", ListKind::Allow, &[])
            },
            Some(T),
            BOOT
        ),
        Ok(())
    );
}

#[test]
fn r21_start_now() {
    let mut state = base_state();
    // Trusted time is needed.
    assert_eq!(
        lock::apply(
            &mut state,
            Change::StartNow {
                list_id: "allow".to_string(),
                minutes: 30,
                id: "n1".to_string()
            },
            None,
            BOOT
        ),
        Err(LockError::Invalid("trusted time unknown".to_string()))
    );
    // 0 minutes and past one year are refused.
    for minutes in [0, 525_601] {
        assert_eq!(
            lock::apply(
                &mut state,
                Change::StartNow {
                    list_id: "allow".to_string(),
                    minutes,
                    id: "n1".to_string()
                },
                Some(T),
                BOOT
            ),
            Err(LockError::Invalid(
                "minutes must be 1 to 525600".to_string()
            ))
        );
    }
    // The list must exist.
    assert_eq!(
        lock::apply(
            &mut state,
            Change::StartNow {
                list_id: "ghost".to_string(),
                minutes: 30,
                id: "n1".to_string()
            },
            Some(T),
            BOOT
        ),
        Err(LockError::NotFound)
    );
    // A working StartNow: the schedule is active at once, with the chosen end.
    assert_eq!(
        lock::apply(
            &mut state,
            Change::StartNow {
                list_id: "allow".to_string(),
                minutes: 30,
                id: "n1".to_string()
            },
            Some(T),
            BOOT
        ),
        Ok(())
    );
    assert_eq!(state.generation, 1);
    let added = &state.schedules[0];
    assert_eq!(
        added,
        &Schedule {
            id: "n1".to_string(),
            list_id: "allow".to_string(),
            start: T,
            end: EndRule::At { end: T + 30 * MIN },
            repeat: None,
            breaks: None,
            test_mode: false,
            cancelled: false,
            allowance_min: None,
            intention: None,
        }
    );
    assert!(schedule::is_enforcing(added, T + MIN, BOOT));
    assert!(lock::is_locked(&state, Some(T), BOOT));
    // The id must be new.
    assert_eq!(
        lock::apply(
            &mut state,
            Change::StartNow {
                list_id: "allow".to_string(),
                minutes: 30,
                id: "n1".to_string()
            },
            Some(T + MIN),
            BOOT
        ),
        Err(LockError::Invalid(
            "a schedule with this id already exists".to_string()
        ))
    );
}

#[test]
fn r22_locked_actions_fail() {
    type LooseningOp = Box<dyn Fn(&State) -> Change>;

    // Every loosening action, built from the state it runs on.
    let loosening_ops: Vec<LooseningOp> = vec![
        Box::new(|_| Change::Quit),
        Box::new(|_| Change::Uninstall),
        Box::new(move |s: &State| Change::UpdateSettings {
            settings: Settings {
                protection_on: false,
                notify_app_blocked: true,
                ..s.settings.clone()
            },
        }),
        Box::new(move |_: &State| Change::UpdateList {
            list: list(
                "allow",
                "Coding",
                ListKind::Allow,
                &["C:/Tools/code.exe", "C:/Tools/git.exe", "C:/Web/chrome.exe"],
            ),
        }),
        Box::new(move |s: &State| Change::UpdateSettings {
            settings: Settings {
                block_task_manager: false,
                ..s.settings.clone()
            },
        }),
        Box::new(move |s: &State| Change::UpdateSettings {
            settings: Settings {
                action: BlockAction::Minimize,
                ..s.settings.clone()
            },
        }),
        Box::new(move |s: &State| Change::UpdateSettings {
            settings: Settings {
                chrome_allowed: vec![app(CHROME_A), app(CHROME_B)],
                ..s.settings.clone()
            },
        }),
        Box::new(move |_: &State| Change::AllowChrome {
            entry: app(CHROME_B),
        }),
    ];

    // Every loosening action fails while locked, with an active block in the first setup and a
    // future-only schedule in the second.
    let with_chrome = |mut s: State| {
        s.settings.chrome_allowed = vec![app(CHROME_A)];
        s
    };
    let setups = [
        (with_chrome(active_locked()), "active block"),
        (with_chrome(future_locked()), "future schedule"),
    ];
    for (setup, label) in setups {
        for op in &loosening_ops {
            let before = setup.clone();
            let mut work = before.clone();
            let res = lock::apply(&mut work, op(&before), Some(T), BOOT);
            assert!(res.is_err(), "{label}: this change must fail while locked");
            assert_eq!(
                work, before,
                "{label}: the state is unchanged after a failure"
            );
            assert_eq!(
                work.generation, before.generation,
                "{label}: the generation is unchanged after a failure"
            );
        }
    }

    // Removing a Chrome entry is stricter, so it passes while locked.
    let mut work = with_chrome(active_locked());
    let mut stripped = work.settings.clone();
    stripped.chrome_allowed.clear();
    assert_eq!(
        lock::apply(
            &mut work,
            Change::UpdateSettings { settings: stripped },
            Some(T),
            BOOT
        ),
        Ok(())
    );
    assert!(work.settings.chrome_allowed.is_empty());
    assert_eq!(work.generation, 2);

    // When nothing is scheduled, the same actions succeed, except Quit and Uninstall: they
    // are refused at all times (owner, 25 Nov 2026).
    let mut state = base_state();
    assert_eq!(
        state.generation, 0,
        "the setups above ran on their own copies"
    );
    for op in &loosening_ops {
        let change = op(&state);
        let expected = match change {
            Change::Quit | Change::Uninstall => Err(LockError::Permanent),
            _ => Ok(()),
        };
        assert_eq!(lock::apply(&mut state, change, Some(T), BOOT), expected);
    }
    assert!(!state.settings.protection_on);
    assert!(!state.settings.block_task_manager);
    assert_eq!(state.settings.action, BlockAction::Minimize);
    assert_eq!(
        state.settings.chrome_allowed,
        vec![app(CHROME_A), app(CHROME_B)]
    );
    assert_eq!(
        state
            .lists
            .iter()
            .find(|l| l.id == "allow")
            .map(|l| l.apps.len()),
        Some(3),
        "the loosened list edit went through when nothing was scheduled"
    );
    assert_eq!(
        state.generation, 6,
        "Quit and Uninstall do not bump the generation"
    );
}

/// Owner rule (25 Nov 2026): Lockdown is never stopped or uninstalled, with or without a
/// block, and with trusted time known or not.
#[test]
fn never_quit_or_uninstall() {
    let setups = [
        (base_state(), "nothing scheduled"),
        (active_locked(), "active block"),
        (future_locked(), "future schedule"),
    ];
    for (setup, label) in setups {
        for now in [Some(T), None] {
            for change in [Change::Quit, Change::Uninstall] {
                let mut work = setup.clone();
                assert_eq!(
                    lock::apply(&mut work, change, now, BOOT),
                    Err(LockError::Permanent),
                    "{label}, now {now:?}"
                );
                assert_eq!(work, setup, "{label}: nothing changes");
            }
        }
    }
}

#[test]
fn r28_chrome_blocked_by_default() {
    let chrome = app(CHROME_A);

    // While a test-mode block runs, Chrome cannot be added.
    let mut state = base_state();
    assert_eq!(
        lock::apply(
            &mut state,
            Change::StartTest {
                list_id: "allow".to_string(),
                minutes: 5,
                id: "t".to_string()
            },
            Some(T),
            BOOT
        ),
        Ok(())
    );
    let before = state.clone();
    assert_eq!(
        lock::apply(
            &mut state,
            Change::AllowChrome {
                entry: chrome.clone()
            },
            Some(T),
            BOOT
        ),
        Err(LockError::Locked)
    );
    assert_eq!(state, before);

    // After the test block is cancelled, the lock is gone and Chrome can be added.
    assert_eq!(
        lock::apply(
            &mut state,
            Change::CancelTest {
                id: "t".to_string()
            },
            None,
            BOOT
        ),
        Ok(())
    );
    assert_eq!(
        lock::apply(
            &mut state,
            Change::AllowChrome {
                entry: chrome.clone()
            },
            Some(T),
            BOOT
        ),
        Ok(())
    );
    assert_eq!(state.settings.chrome_allowed, vec![chrome.clone()]);
    assert_eq!(state.generation, 3);
    // A second add of the same path does not duplicate the entry, and still counts as a save.
    assert_eq!(
        lock::apply(
            &mut state,
            Change::AllowChrome {
                entry: chrome.clone()
            },
            Some(T),
            BOOT
        ),
        Ok(())
    );
    assert_eq!(state.settings.chrome_allowed, vec![chrome]);
    assert_eq!(state.generation, 4);

    // With no block at all, from a fresh state, it works.
    let mut empty = base_state();
    assert_eq!(
        lock::apply(
            &mut empty,
            Change::AllowChrome {
                entry: app(CHROME_A)
            },
            Some(T),
            BOOT
        ),
        Ok(())
    );
    assert_eq!(empty.settings.chrome_allowed.len(), 1);
    // A running test-mode block also blocks the add; at the deadline the block has ended by
    // itself and the add works.
    assert_eq!(
        lock::apply(
            &mut empty,
            Change::StartTest {
                list_id: "allow".to_string(),
                minutes: 5,
                id: "t2".to_string()
            },
            Some(T),
            BOOT
        ),
        Ok(())
    );
    assert_eq!(
        lock::apply(
            &mut empty,
            Change::AllowChrome {
                entry: app(CHROME_B)
            },
            Some(T + 5 * MIN - 1),
            BOOT
        ),
        Err(LockError::Locked)
    );
    assert_eq!(
        lock::apply(
            &mut empty,
            Change::AllowChrome {
                entry: app(CHROME_B)
            },
            Some(T + 5 * MIN),
            BOOT
        ),
        Ok(())
    );
    assert_eq!(empty.settings.chrome_allowed.len(), 2);
}

#[test]
fn r31_test_mode_cancel() {
    let mut state = base_state();
    // Test mode lasts 5 to 10 minutes: 4 and 11 are refused.
    for minutes in [4, 11] {
        assert_eq!(
            lock::apply(
                &mut state,
                Change::StartTest {
                    list_id: "allow".to_string(),
                    minutes,
                    id: "t1".to_string()
                },
                Some(T),
                BOOT
            ),
            Err(LockError::Invalid(
                "test mode lasts 5 to 10 minutes".to_string()
            ))
        );
    }
    // A test block needs trusted time.
    assert_eq!(
        lock::apply(
            &mut state,
            Change::StartTest {
                list_id: "allow".to_string(),
                minutes: 5,
                id: "t1".to_string()
            },
            None,
            BOOT
        ),
        Err(LockError::Invalid("trusted time unknown".to_string()))
    );
    // A 5-minute test block starts and runs toward its deadline, but does not lock.
    assert_eq!(
        lock::apply(
            &mut state,
            Change::StartTest {
                list_id: "allow".to_string(),
                minutes: 5,
                id: "t1".to_string()
            },
            Some(T),
            BOOT
        ),
        Ok(())
    );
    assert_eq!(state.generation, 1);
    assert!(state.schedules[0].test_mode);
    assert!(!state.schedules[0].cancelled);
    assert!(schedule::is_enforcing(&state.schedules[0], T + MIN, BOOT));
    assert!(!lock::is_locked(&state, Some(T), BOOT));
    assert_eq!(
        lock::apply(&mut state, Change::Quit, Some(T), BOOT),
        Err(LockError::Permanent),
        "a test block does not lock the machine, but Quit is refused at all times (owner, 25 Nov 2026)"
    );
    assert_eq!(state.generation, 1, "Quit changes nothing");

    // Cancelling the test block works and ends it at once.
    assert_eq!(
        lock::apply(
            &mut state,
            Change::CancelTest {
                id: "t1".to_string()
            },
            Some(T + MIN),
            BOOT
        ),
        Ok(())
    );
    assert!(state.schedules[0].cancelled);
    assert_eq!(state.generation, 2);
    assert!(!schedule::is_enforcing(
        &state.schedules[0],
        T + 2 * MIN,
        BOOT
    ));
    assert_eq!(
        lock::apply(
            &mut state,
            Change::CancelTest {
                id: "t1".to_string()
            },
            Some(T),
            BOOT
        ),
        Ok(()),
        "cancelling a cancelled test block is fine"
    );

    // A cancelled test block counts as ended and can be removed.
    assert_eq!(
        lock::apply(
            &mut state,
            Change::RemoveSchedule {
                id: "t1".to_string()
            },
            None,
            BOOT
        ),
        Ok(())
    );

    // Cancel on a normal block is refused.
    assert_eq!(
        lock::apply(
            &mut state,
            Change::StartNow {
                list_id: "allow".to_string(),
                minutes: 30,
                id: "n1".to_string()
            },
            Some(T),
            BOOT
        ),
        Ok(())
    );
    assert_eq!(
        lock::apply(
            &mut state,
            Change::CancelTest {
                id: "n1".to_string()
            },
            Some(T),
            BOOT
        ),
        Err(LockError::NotTestMode)
    );
    assert!(!state.schedules.iter().any(|s| s.id == "n1" && s.cancelled));
    assert_eq!(
        lock::apply(
            &mut state,
            Change::CancelTest {
                id: "ghost".to_string()
            },
            Some(T),
            BOOT
        ),
        Err(LockError::NotFound)
    );
}

#[test]
fn r14_notifications() {
    let mut state = active_locked();

    let mut quiet = state.settings.clone();
    quiet.notify_block_start = false;
    quiet.notify_break_start = false;
    quiet.notify_break_end = false;
    quiet.notify_block_end = false;
    quiet.use_24h = true;
    assert_eq!(
        lock::apply(
            &mut state,
            Change::UpdateSettings { settings: quiet },
            Some(T),
            BOOT
        ),
        Ok(())
    );
    assert!(!state.settings.notify_block_start);
    assert!(!state.settings.notify_break_start);
    assert!(!state.settings.notify_break_end);
    assert!(!state.settings.notify_block_end);
    assert!(
        state.settings.protection_on,
        "notice switches must not touch enforcement (R14)"
    );
    assert_eq!(state.generation, 2);
}

#[test]
fn r52_in_use_list_edit_compares_whole_entries() {
    // Regression (lead review): a same-path entry with fewer stored identity fields loosens the
    // match, so it must count as an edit that is not stricter.
    let mut state = base_state();
    state.lists[0].apps[0].product_name = Some("Visual Studio Code".to_string());
    assert_eq!(
        lock::apply(
            &mut state,
            Change::StartNow {
                list_id: "allow".to_string(),
                minutes: 30,
                id: "now-allow".to_string(),
            },
            Some(T),
            BOOT
        ),
        Ok(())
    );
    let before = state.clone();

    let mut allow = state.lists[0].clone();
    allow.apps[0].product_name = None;
    assert_eq!(
        lock::apply(
            &mut state,
            Change::UpdateList { list: allow },
            Some(T + 60_000),
            BOOT
        ),
        Err(LockError::Locked)
    );
    assert_eq!(state, before);
}

fn tighten(id: &str, start_now: bool, add_minutes: u32) -> Change {
    Change::TightenSchedule {
        id: id.to_string(),
        start_now,
        add_minutes,
    }
}

fn end_of(state: &State, id: &str) -> Millis {
    match state
        .schedules
        .iter()
        .find(|s| s.id == id)
        .expect("schedule")
        .end
    {
        EndRule::At { end } => end,
        EndRule::UntilRestart { .. } => panic!("expected an end time"),
    }
}

/// R18 addendum (21 Nov 2026): a running one-time block may end later, while locked.
#[test]
fn r18_running_block_can_end_later() {
    let mut state = active_locked();
    let end = end_of(&state, "now");
    assert_eq!(
        lock::apply(&mut state, tighten("now", false, 15), Some(T), BOOT),
        Ok(())
    );
    assert_eq!(end_of(&state, "now"), end + 15 * MIN);
    // Starting now does nothing for a block that already runs: nothing to change.
    assert!(matches!(
        lock::apply(&mut state, tighten("now", true, 0), Some(T), BOOT),
        Err(LockError::Invalid(_))
    ));
    // The start of a running block never moves.
    let start = state.schedules[0].start;
    assert_eq!(
        lock::apply(&mut state, tighten("now", true, 60), Some(T + MIN), BOOT),
        Ok(())
    );
    assert_eq!(state.schedules[0].start, start);
    assert_eq!(end_of(&state, "now"), end + 75 * MIN);
}

/// R18 addendum: a block that has not started may start now and end later.
#[test]
fn r18_scheduled_block_can_start_now_and_end_later() {
    let mut state = future_locked();
    assert_eq!(
        lock::apply(&mut state, tighten("later", true, 0), Some(T), BOOT),
        Ok(())
    );
    let s = state.schedules.iter().find(|s| s.id == "later").unwrap();
    assert_eq!(s.start, T);
    assert_eq!(end_of(&state, "later"), T + 40 * MIN);
    assert!(lock::is_locked(&state, Some(T), BOOT));
    assert_eq!(
        lock::apply(&mut state, tighten("later", false, 30), Some(T), BOOT),
        Ok(())
    );
    assert_eq!(end_of(&state, "later"), T + 70 * MIN);
}

/// R18 addendum: nothing can make a block weaker, and the edit has its limits.
#[test]
fn r18_tighten_refuses_what_it_cannot_do() {
    let mut state = base_state();
    let mut repeat = sched("repeat", "allow", T, T + 60 * MIN);
    repeat.repeat = Some(Repeat::Daily { until: T + 2 * DAY });
    let mut restart = sched("restart", "allow", T, T + 60 * MIN);
    restart.end = EndRule::UntilRestart {
        boot_id: BOOT.to_string(),
    };
    for s in [
        repeat,
        restart,
        sched("over", "allow", T - 60 * MIN, T - MIN),
    ] {
        state.schedules.push(s);
    }
    assert_eq!(
        lock::apply(
            &mut state,
            Change::StartTest {
                list_id: "allow".to_string(),
                minutes: 5,
                id: "test".to_string()
            },
            Some(T),
            BOOT
        ),
        Ok(())
    );
    let before = state.clone();
    for id in ["repeat", "restart", "over", "test"] {
        assert!(
            matches!(
                lock::apply(&mut state, tighten(id, true, 15), Some(T), BOOT),
                Err(LockError::Invalid(_))
            ),
            "{id}"
        );
    }
    assert_eq!(
        lock::apply(&mut state, tighten("missing", false, 15), Some(T), BOOT),
        Err(LockError::NotFound)
    );
    // Trusted time unknown: refused.
    assert!(matches!(
        lock::apply(&mut state, tighten("repeat", false, 15), None, BOOT),
        Err(LockError::Invalid(_))
    ));
    assert_eq!(state, before);

    // At most one year long.
    let mut state = active_locked();
    assert!(matches!(
        lock::apply(&mut state, tighten("now", false, 525_600), Some(T), BOOT),
        Err(LockError::Invalid(_))
    ));
}

/// 22 Nov 2026 red-team fixes: what AddSchedule now refuses, and what a real block switches on.
#[test]
fn add_schedule_bounds_and_protection() {
    let add = |state: &mut State, s: Schedule| {
        lock::apply(state, Change::AddSchedule { schedule: s }, Some(T), BOOT)
    };
    let invalid = |r: Result<(), LockError>| matches!(r, Err(LockError::Invalid(_)));

    // A weekday outside 0..=6 never matches a day, so the repeat would never enforce.
    let mut state = base_state();
    let mut s = sched("w", "allow", T + MIN, T + 31 * MIN);
    s.repeat = Some(Repeat::Weekdays {
        days: vec![7],
        until: T + 30 * DAY,
    });
    assert!(invalid(add(&mut state, s)), "weekday 7");
    assert!(state.schedules.is_empty());

    // One block lasts at most one year (R18 addendum, R21), as for StartNow and tighten.
    let year = 525_600 * MIN;
    let s = sched("y", "allow", T + MIN, T + MIN + year + MIN);
    assert!(invalid(add(&mut state, s)), "over a year");
    let s = sched("y", "allow", T + MIN, T + MIN + year);
    assert_eq!(add(&mut state, s), Ok(()), "exactly a year");

    // R53: the intention holds at most 80 characters.
    let mut s = sched("i", "allow", T + MIN, T + 31 * MIN);
    s.intention = Some("x".repeat(81));
    assert!(invalid(add(&mut state, s)), "81 characters");
    let mut s = sched("i", "allow", T + MIN, T + 31 * MIN);
    s.intention = Some("é".repeat(80));
    assert_eq!(add(&mut state, s), Ok(()), "80 characters, not bytes");

    // Schedule ids are 1 to 64 characters.
    let s = sched(&"a".repeat(65), "allow", T + MIN, T + 31 * MIN);
    assert!(invalid(add(&mut state, s)), "65-character id");
    let s = sched("", "allow", T + MIN, T + 31 * MIN);
    assert!(invalid(add(&mut state, s)), "empty id");

    // A real block switches protection on; with it off the block would close nothing.
    let mut state = base_state();
    state.settings.protection_on = false;
    let s = sched("p", "allow", T + MIN, T + 31 * MIN);
    assert_eq!(add(&mut state, s), Ok(()));
    assert!(state.settings.protection_on, "AddSchedule");
    let mut state = base_state();
    state.settings.protection_on = false;
    let r = lock::apply(
        &mut state,
        Change::StartNow {
            list_id: "allow".to_string(),
            minutes: 30,
            id: "now-1".to_string(),
        },
        Some(T),
        BOOT,
    );
    assert_eq!(r, Ok(()));
    assert!(state.settings.protection_on, "StartNow");
}
