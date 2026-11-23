//! Core tests for schedules and the IST calendar: R7, R8, R9, R13, R16, R25, R31, R46.

use lockdown_core::ist;
use lockdown_core::model::{Breaks, EndRule, Millis, Repeat, Schedule};
use lockdown_core::schedule::{self, ScheduleError};

const MIN: Millis = 60_000;
const HOUR: Millis = 60 * MIN;
const DAY: Millis = 86_400_000;

fn block(id: &str, start: Millis, end: Millis) -> Schedule {
    Schedule {
        id: id.to_string(),
        list_id: "lists".to_string(),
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

/// 23 Nov 2026 is a Monday (weekday 0); 20 Nov 2026 a Friday, 19 Nov a Thursday.
#[test]
fn r13_clock_format() {
    assert_eq!(ist::from_ist(2026, 1, 1, 0, 0), 1_767_205_800_000);
    assert_eq!(ist::from_ist(2026, 11, 19, 18, 5), 1_795_091_700_000);
    assert_eq!(ist::from_ist(2026, 11, 23, 9, 0), 1_795_404_600_000);
    assert_eq!(
        ist::ist_parts(ist::from_ist(2026, 1, 1, 0, 0)),
        (2026, 1, 1, 3, 0)
    );
    assert_eq!(
        ist::ist_parts(ist::from_ist(2026, 11, 23, 9, 0)),
        (2026, 11, 23, 0, 9 * HOUR)
    );
    let t = ist::from_ist(2026, 11, 19, 18, 5);
    assert_eq!(ist::format_ist(t, true), "2026-11-19 18:05");
    assert_eq!(ist::format_ist(t, false), "2026-11-19 6:05 PM");
    let five_past_midnight = ist::from_ist(2026, 11, 19, 0, 5);
    assert_eq!(
        ist::format_ist(five_past_midnight, true),
        "2026-11-19 00:05"
    );
    assert_eq!(
        ist::format_ist(five_past_midnight, false),
        "2026-11-19 12:05 AM"
    );
    let five_past_noon = ist::from_ist(2026, 11, 19, 12, 5);
    assert_eq!(ist::format_ist(five_past_noon, true), "2026-11-19 12:05");
    assert_eq!(
        ist::format_ist(five_past_noon, false),
        "2026-11-19 12:05 PM"
    );
    // A negative instant (before 1970) and a leap year.
    let neg = ist::from_ist(1969, 12, 31, 23, 59);
    assert!(neg < 0);
    assert_eq!(ist::ist_parts(neg), (1969, 12, 31, 2, 23 * HOUR + 59 * MIN));
    assert_eq!(ist::format_ist(neg, true), "1969-12-31 23:59");
    let leap = ist::from_ist(2024, 2, 29, 12, 0);
    assert_eq!(ist::ist_parts(leap), (2024, 2, 29, 3, 12 * HOUR));
    assert_eq!(ist::format_ist(leap, true), "2024-02-29 12:00");
    // Epoch midnight in UTC is 05:30 IST of the same civil day.
    assert_eq!(ist::ist_parts(0), (1970, 1, 1, 3, 5 * HOUR + 30 * MIN));
    // Parts round-trip back to the same instant.
    for &(y, mo, d, h, mi) in &[
        (2026, 1, 1, 0, 0),
        (2026, 11, 19, 18, 5),
        (2024, 2, 29, 23, 59),
        (1969, 12, 31, 23, 59),
        (1970, 1, 1, 5, 30),
    ] {
        let t = ist::from_ist(y, mo, d, h, mi);
        let p = ist::ist_parts(t);
        let tod = i64::from(h) * HOUR + i64::from(mi) * MIN;
        assert_eq!((p.0, p.1, p.2, p.4), (y, mo, d, tod));
    }
}

#[test]
fn r07_timer_ends_at_chosen_time() {
    let start = ist::from_ist(2026, 11, 20, 10, 0);
    let end = start + HOUR;
    let s = block("t7", start, end);
    assert_eq!(schedule::validate(&s, true), Ok(()));
    assert!(!schedule::is_enforcing(&s, start - 1, "b"));
    assert!(schedule::is_enforcing(&s, start, "b"));
    assert!(schedule::is_enforcing(&s, end - 1, "b"));
    assert!(!schedule::is_enforcing(&s, end, "b"));
    assert!(!schedule::has_ended(&s, end - 1, "b"));
    assert!(schedule::has_ended(&s, end, "b"));
    assert!(schedule::is_in_occurrence(&s, start, "b"));
    assert!(!schedule::is_in_occurrence(&s, end, "b"));
    assert_eq!(schedule::occurrences(&s, start, end), vec![(start, end)]);
    assert!(schedule::occurrences(&s, end, end + DAY).is_empty());
}

#[test]
fn r08_until_restart() {
    let start = ist::from_ist(2026, 11, 20, 10, 0);
    let s = Schedule {
        end: EndRule::UntilRestart {
            boot_id: "boot-a".to_string(),
        },
        ..block("t8", start, start)
    };
    // Owner, 23 Nov 2026: no new Until-restart block is saved (a restart was too easy a
    // bypass). One already stored still runs as before, checked below.
    assert_eq!(
        schedule::validate(&s, true),
        Err(ScheduleError::UntilRestartGone)
    );
    // Sleep is not a restart: still enforcing 60 days later on the same boot id.
    let later = start + 60 * DAY;
    assert!(schedule::is_enforcing(&s, later, "boot-a"));
    assert!(!schedule::has_ended(&s, later, "boot-a"));
    // A restart (a different boot id) ends it.
    assert!(!schedule::is_enforcing(&s, later, "boot-b"));
    assert!(schedule::has_ended(&s, later, "boot-b"));
    // Not enforcing before the start.
    assert!(!schedule::is_enforcing(&s, start - 1, "boot-a"));
    // A repeat on an UntilRestart rule is rejected too.
    let mut r = s.clone();
    r.repeat = Some(Repeat::Daily { until: start + DAY });
    assert!(schedule::validate(&r, true).is_err());
}

#[test]
fn r09_break_pauses_enforcement() {
    let start = ist::from_ist(2026, 11, 20, 9, 0);
    let end = start + 60 * MIN;
    let mut s = block("t9", start, end);
    s.breaks = Some(Breaks {
        work_min: 25,
        break_min: 5,
    });
    // Work first, then break, then work again; the break never moves the end.
    assert!(!schedule::in_break(&s, start));
    assert!(schedule::is_enforcing(&s, start + 10 * MIN, "b"));
    assert!(schedule::is_in_occurrence(&s, start + 27 * MIN, "b"));
    assert!(schedule::in_break(&s, start + 27 * MIN));
    assert!(!schedule::is_enforcing(&s, start + 27 * MIN, "b"));
    // Back to work when the break ends.
    assert!(!schedule::in_break(&s, start + 31 * MIN));
    assert!(schedule::is_enforcing(&s, start + 31 * MIN, "b"));
    assert!(schedule::in_break(&s, start + 57 * MIN));
    assert!(!schedule::is_enforcing(&s, start + 57 * MIN, "b"));
    // At exactly +60 the occurrence is over: a break cannot push it out.
    assert!(!schedule::is_in_occurrence(&s, start + 60 * MIN, "b"));
    assert!(!schedule::in_break(&s, start + 60 * MIN));
    assert!(!schedule::is_enforcing(&s, start + 60 * MIN, "b"));
    assert!(schedule::has_ended(&s, start + 60 * MIN, "b"));
    assert_eq!(schedule::occurrences(&s, start, end), vec![(start, end)]);
}

#[test]
fn r16_schedule_fields() {
    let start = ist::from_ist(2026, 11, 20, 9, 0);
    let s = block("t16", start, start + HOUR);
    assert_eq!(
        schedule::validate(&s, false),
        Err(ScheduleError::NoSuchList)
    );
    assert_eq!(
        schedule::validate(&block("t16", start, start), true),
        Err(ScheduleError::EndBeforeStart)
    );
    let mut short = block("t16", start, start + 4 * MIN);
    short.test_mode = true;
    assert_eq!(
        schedule::validate(&short, true),
        Err(ScheduleError::BadTestLength)
    );
    let mut noend = block("t16", start, start + HOUR);
    noend.repeat = Some(Repeat::Daily { until: start });
    assert_eq!(
        schedule::validate(&noend, true),
        Err(ScheduleError::RepeatNeedsEnd)
    );
    let mut nowd = block("t16", start, start + HOUR);
    nowd.repeat = Some(Repeat::Weekdays {
        days: vec![],
        until: start + 7 * DAY,
    });
    assert_eq!(
        schedule::validate(&nowd, true),
        Err(ScheduleError::NoWeekdays)
    );
    let mut long_occ = block("t16", start, start + 25 * HOUR);
    long_occ.repeat = Some(Repeat::Daily {
        until: start + 10 * DAY,
    });
    assert_eq!(
        schedule::validate(&long_occ, true),
        Err(ScheduleError::OccurrenceTooLong)
    );
    // The length may be months: a 90-day block enforces at +45 days and ends at +90.
    let months = block("t16", start, start + 90 * DAY);
    assert!(schedule::is_enforcing(&months, start + 45 * DAY, "b"));
    assert!(!schedule::has_ended(&months, start + 45 * DAY, "b"));
    assert!(!schedule::is_enforcing(&months, start + 90 * DAY, "b"));
    assert!(schedule::has_ended(&months, start + 90 * DAY, "b"));
}

#[test]
fn r46_repeat_needs_end() {
    // Mon and Wed 09:00 to 12:00 IST from Mon 23 Nov 2026 until 7 Dec 2026 00:00 IST.
    let start = ist::from_ist(2026, 11, 23, 9, 0);
    let until = ist::from_ist(2026, 12, 7, 0, 0);
    let mut mw = block("t46", start, start + 3 * HOUR);
    mw.repeat = Some(Repeat::Weekdays {
        days: vec![0, 2],
        until,
    });
    let occ = schedule::occurrences(&mw, start - DAY, until + DAY);
    let dates: Vec<(u32, u32)> = occ
        .iter()
        .map(|(st, _)| {
            let p = ist::ist_parts(*st);
            (p.1, p.2)
        })
        .collect();
    assert_eq!(dates, vec![(11, 23), (11, 25), (11, 30), (12, 2)]);
    for (st, en) in &occ {
        assert_eq!(*en - *st, 3 * HOUR);
        assert!(matches!(ist::ist_parts(*st).3, 0 | 2));
    }
    // The last occurrence ends on Wed 2 Dec at 12:00 IST.
    assert!(!schedule::has_ended(
        &mw,
        ist::from_ist(2026, 12, 2, 11, 59),
        "b"
    ));
    assert!(schedule::has_ended(
        &mw,
        ist::from_ist(2026, 12, 2, 12, 0),
        "b"
    ));

    // Daily 22:00 to 01:00 IST from 20 Nov 2026 until 23 Nov 2026 00:00 IST: 3 occurrences.
    let dstart = ist::from_ist(2026, 11, 20, 22, 0);
    let mut daily = block("t46", dstart, dstart + 3 * HOUR);
    daily.repeat = Some(Repeat::Daily {
        until: ist::from_ist(2026, 11, 23, 0, 0),
    });
    let docc = schedule::occurrences(&daily, dstart - DAY, until + DAY);
    assert_eq!(docc.len(), 3);
    for pair in docc.windows(2) {
        assert_eq!(pair[1].0 - pair[0].0, DAY);
    }
    // Enforcing in the tail past midnight: 22 Nov 00:30 sits in the 21 Nov occurrence.
    assert!(schedule::is_enforcing(
        &daily,
        ist::from_ist(2026, 11, 22, 0, 30),
        "b"
    ));
    assert!(schedule::has_ended(
        &daily,
        ist::from_ist(2026, 11, 23, 1, 0),
        "b"
    ));
    assert!(!schedule::is_enforcing(
        &daily,
        ist::from_ist(2026, 11, 23, 2, 0),
        "b"
    ));

    // A repeat with until <= start is rejected.
    let mut early = block("t46", dstart, dstart + HOUR);
    early.repeat = Some(Repeat::Daily { until: dstart });
    assert_eq!(
        schedule::validate(&early, true),
        Err(ScheduleError::RepeatNeedsEnd)
    );
    // A repeating occurrence longer than 24 hours is rejected.
    let mut long = block("t46", dstart, dstart + 25 * HOUR);
    long.repeat = Some(Repeat::Daily {
        until: dstart + 5 * DAY,
    });
    assert_eq!(
        schedule::validate(&long, true),
        Err(ScheduleError::OccurrenceTooLong)
    );
}

#[test]
fn r25_clock_change_ignored() {
    // The core never reads the PC time zone (R25): set one and the IST answers must not move.
    std::env::set_var("TZ", "America/New_York");
    let t = ist::from_ist(2026, 11, 19, 18, 5);
    assert_eq!(ist::format_ist(t, true), "2026-11-19 18:05");
    assert_eq!(ist::format_ist(t, false), "2026-11-19 6:05 PM");
    let start = ist::from_ist(2026, 11, 23, 9, 0);
    let mut daily = block("t25", start, start + 3 * HOUR);
    daily.repeat = Some(Repeat::Daily {
        until: ist::from_ist(2026, 11, 25, 0, 0),
    });
    let occ = schedule::occurrences(&daily, start - DAY, ist::from_ist(2026, 11, 26, 0, 0));
    let dates: Vec<(i32, u32, u32)> = occ
        .iter()
        .map(|(st, _)| {
            let p = ist::ist_parts(*st);
            (p.0, p.1, p.2)
        })
        .collect();
    assert_eq!(dates, vec![(2026, 11, 23), (2026, 11, 24)]);
}

#[test]
fn r31_test_mode_cancel() {
    let start = ist::from_ist(2026, 11, 20, 10, 0);
    let mk = |mins: Millis| Schedule {
        test_mode: true,
        ..block("t31", start, start + mins * MIN)
    };
    assert_eq!(
        schedule::validate(&mk(4), true),
        Err(ScheduleError::BadTestLength)
    );
    assert_eq!(
        schedule::validate(&mk(11), true),
        Err(ScheduleError::BadTestLength)
    );
    assert_eq!(schedule::validate(&mk(5), true), Ok(()));
    assert_eq!(schedule::validate(&mk(10), true), Ok(()));
    // An uncancelled test block enforces and ends at its deadline.
    assert!(schedule::is_enforcing(&mk(5), start + MIN, "b"));
    assert!(!schedule::is_enforcing(&mk(5), start + 5 * MIN, "b"));
    // A cancelled test block never enforces and has ended.
    let mut cancelled = mk(5);
    cancelled.cancelled = true;
    assert!(!schedule::is_enforcing(&cancelled, start + MIN, "b"));
    assert!(schedule::has_ended(&cancelled, start, "b"));
    assert!(schedule::has_ended(&cancelled, start + 3 * MIN, "b"));
}

/// RT7L-01: the break numbers come over the pipe, so `validate` refuses those a u32 cycle
/// cannot hold (0, or more than one day, either field). The error names the break numbers,
/// like the other ScheduleError texts.
#[test]
fn rt7l_01_bad_breaks_refused() {
    let start = ist::from_ist(2026, 11, 20, 9, 0);
    let end = start + 60 * MIN;
    let bad = |work_min: u32, break_min: u32| {
        let mut s = block("t-a1", start, end);
        s.breaks = Some(Breaks {
            work_min,
            break_min,
        });
        schedule::validate(&s, true).unwrap_err().to_string()
    };
    for (msg, w, b) in [
        ("zero work", 0, 5),
        ("zero break", 25, 0),
        ("work over one day", 1441, 5),
        ("break over one day", 5, 1441),
        ("u32::MAX break", 25, u32::MAX),
    ] {
        let err = bad(w, b);
        assert!(
            err.contains("break"),
            "{msg}: expected a break error, got: {err}"
        );
    }
    // One day on each side is the edge and stays allowed.
    let mut edges = block("t-a1", start, end);
    edges.breaks = Some(Breaks {
        work_min: 1440,
        break_min: 1440,
    });
    assert_eq!(schedule::validate(&edges, true), Ok(()));
}

/// RT7L-01: a schedule already stored with bad break numbers must not crash. `in_break`
/// treats it as never in a break, so the block enforces straight through.
#[test]
fn rt7l_01_stored_bad_breaks_enforce_through() {
    let start = ist::from_ist(2026, 11, 20, 9, 0);
    let end = start + 60 * MIN;
    let mut stored = block("t-a1", start, end);
    stored.breaks = Some(Breaks {
        work_min: 1,
        break_min: u32::MAX, // the old code overflowed the u32 cycle sum here
    });
    assert!(!schedule::in_break(&stored, start + 2 * MIN));
    assert!(schedule::is_enforcing(&stored, start + 2 * MIN, "b"));
    assert!(schedule::is_in_occurrence(&stored, start + 2 * MIN, "b"));
    // An UntilRestart block started far before the epoch also passes through the
    // minutes-since-start computation without an overflow.
    let mut old = block("t-old", i64::MIN, 0);
    old.end = EndRule::UntilRestart {
        boot_id: "b-a".to_string(),
    };
    old.breaks = Some(Breaks {
        work_min: 25,
        break_min: 5,
    });
    let _ = schedule::in_break(&old, 0);
    let _ = schedule::is_enforcing(&old, 0, "b-a");
}

/// RT7L-01 (c): no other arithmetic on IPC-given times may panic either. A stored schedule
/// with extreme `start`/`end` values only ever comes out as a plain answer.
#[test]
fn rt7l_01_extreme_times_do_not_panic() {
    // A daily repeat whose occurrence end is i64::MAX.
    let mut huge = block("t-ext", 0, i64::MAX);
    huge.repeat = Some(Repeat::Daily { until: i64::MAX });
    assert!(schedule::is_enforcing(&huge, HOUR, "b"));
    assert!(!schedule::occurrences(&huge, 0, 2 * DAY).is_empty());
    // A repeat backed onto the maximum instant: the last-day walk stays bounded, both for
    // the 24 h guard and the last day hunt.
    let mut end_repeat = block("t-ext", i64::MIN + 1, i64::MAX);
    end_repeat.repeat = Some(Repeat::Daily { until: i64::MAX });
    let _ = schedule::has_ended(&end_repeat, 0, "b");
    let mut weekday_end = block("t-ext", i64::MAX - HOUR, i64::MAX);
    weekday_end.repeat = Some(Repeat::Weekdays {
        days: vec![0, 1, 2, 3, 4, 5, 6],
        until: i64::MAX,
    });
    let _ = schedule::has_ended(&weekday_end, i64::MAX - HOUR, "b");
}

/// R18 addendum: only a schedule that had already ended a full day ago may leave the state. A
/// repeat whose last day is still to come, and a cancelled block that started within the day,
/// stay.
#[test]
fn r18_prunable_only_a_day_after_the_end() {
    let start = 1_795_000_000_000;
    let s = block("p1", start, start + 60 * 60_000);
    let end = start + 60 * 60_000;
    assert!(!schedule::prunable(&s, end, "b"), "just ended");
    assert!(!schedule::prunable(&s, end + DAY - 1, "b"));
    assert!(schedule::prunable(&s, end + DAY, "b"));

    let mut daily = block("p2", start, end);
    daily.repeat = Some(Repeat::Daily {
        until: start + 7 * DAY,
    });
    assert!(
        !schedule::prunable(&daily, end + 3 * DAY, "b"),
        "repeats left"
    );
    assert!(schedule::prunable(&daily, start + 9 * DAY, "b"));

    let mut cancelled = block("p3", start, start + 30 * DAY);
    cancelled.cancelled = true;
    assert!(!schedule::prunable(&cancelled, start + DAY - 1, "b"));
    assert!(schedule::prunable(&cancelled, start + DAY, "b"));

    let mut restart = block("p4", start, end);
    restart.end = EndRule::UntilRestart {
        boot_id: "b".to_string(),
    };
    assert!(
        !schedule::prunable(&restart, start + 5 * DAY, "b"),
        "same boot runs on"
    );
    assert!(schedule::prunable(&restart, start + 5 * DAY, "other"));
    assert!(
        !schedule::prunable(&restart, start + 1, "other"),
        "too early"
    );
}
