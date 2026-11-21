//! Tests for trusted time: R23 (sources), R24 (monotonic anchor), R26 (offline).

use lockdown_core::time::{
    combine, now, parse_http_date, parse_ntp_reply, Anchor, Sample, SourceKind,
};

fn ntp(source: &str, utc: i64, mono: i64) -> Sample {
    Sample {
        source: source.to_string(),
        kind: SourceKind::Ntp,
        utc,
        mono,
        rtt: 50,
    }
}

fn https(source: &str, utc: i64, mono: i64) -> Sample {
    Sample {
        source: source.to_string(),
        kind: SourceKind::Https,
        utc,
        mono,
        rtt: 300,
    }
}

/// One 48-byte NTP reply with fixed fields and the given server timestamps.
fn ntp_reply(t2_utc_ms: i64, t3_utc_ms: i64) -> Vec<u8> {
    let mut b = vec![0u8; 48];
    b[0] = 0x24; // LI 0, VN 4, mode 4 (server).
    b[1] = 2; // stratum.
    b[32..40].copy_from_slice(&ntp_ts(t2_utc_ms));
    b[40..48].copy_from_slice(&ntp_ts(t3_utc_ms));
    b
}

/// UTC ms as a 32.32 NTP timestamp (fraction truncated from whole ms).
fn ntp_ts(utc_ms: i64) -> [u8; 8] {
    let secs = (utc_ms.div_euclid(1000) + 2_208_988_800) as u64;
    let frac = (utc_ms.rem_euclid(1000) as u64 * (1u64 << 32)) / 1000;
    ((secs << 32) | frac).to_be_bytes()
}

#[test]
fn r23_trusted_time_sources() {
    // Two NTP + two HTTPS within 300 ms give an anchor within 300 ms of the NTP median.
    let samples = vec![
        ntp("p0", 1_000_000, 100),
        ntp("p1", 1_000_100, 100),
        https("s0", 1_000_150, 100),
        https("s1", 1_000_250, 100),
    ];
    let a = combine(&samples, 100, "b0").expect("anchor from 2 ntp + 2 https");
    // NTP median is 1_000_050.
    assert!((a.utc - 1_000_050).abs() <= 300);
    assert_eq!(a.mono, 100);
    assert_eq!(a.boot_id, "b0");

    // A third NTP sample an hour off is dropped; the anchor barely moves.
    let mut with_outlier = samples.clone();
    with_outlier.push(ntp("p2", 4_600_000, 100));
    let a2 = combine(&with_outlier, 100, "b0").expect("anchor still exists");
    assert!((a2.utc - 1_000_050).abs() <= 300);

    // NTP only gives None (HTTPS must also survive).
    let ntp_only = vec![ntp("p0", 1_000_000, 100), ntp("p1", 1_000_100, 100)];
    assert_eq!(combine(&ntp_only, 100, "b0"), None);

    // NTP and HTTPS that disagree by 1 hour give None.
    let split = vec![
        ntp("p0", 1_000_000, 100),
        ntp("p1", 1_000_100, 100),
        https("s0", 4_600_100, 100),
        https("s1", 4_600_200, 100),
    ];
    assert_eq!(combine(&split, 100, "b0"), None);

    // Samples taken at different mono are moved to at_mono before comparing.
    let spread = vec![
        ntp("p0", 1_000_000, 0),
        ntp("p1", 1_000_000, 500),
        https("s0", 1_000_300, 1000),
        https("s1", 1_000_200, 200),
    ];
    let a3 = combine(&spread, 1000, "b0").expect("anchor");
    // NTP survivors moved to mono 1000: 1_001_000 and 1_000_500.
    assert_eq!(a3.utc, 1_000_750);
    assert_eq!(a3.mono, 1000);

    // A reply written with t2 = t3 reads back at t3 + rtt/2.
    let t3 = 1_700_000_000_000i64;
    let (utc, rtt) = parse_ntp_reply(&ntp_reply(t3, t3), 0, 50).expect("t2 == t3");
    assert_eq!(utc, t3 + 25);
    assert_eq!(rtt, 50);

    // With 20 ms server processing (t3 - t2 = 20), utc = t3 + (rtt - 20)/2.
    let (utc, rtt) = parse_ntp_reply(&ntp_reply(t3 - 20, t3), 0, 100).expect("20 ms processing");
    assert_eq!(utc, t3 + 40);
    assert_eq!(rtt, 100);

    // Each bad reply rule.
    let good = ntp_reply(t3, t3);
    assert_eq!(parse_ntp_reply(&good[..47], 0, 50), None, "shorter than 48");
    let mut mode3 = good.clone();
    mode3[0] = 0x23; // VN 4, mode 3 (client).
    assert_eq!(parse_ntp_reply(&mode3, 0, 50), None, "mode != 4");
    let mut stratum0 = good.clone();
    stratum0[1] = 0;
    assert_eq!(parse_ntp_reply(&stratum0, 0, 50), None, "stratum 0");
    let mut stratum16 = good.clone();
    stratum16[1] = 16;
    assert_eq!(parse_ntp_reply(&stratum16, 0, 50), None, "stratum >= 16");
    let mut leap3 = good.clone();
    leap3[0] |= 0xC0; // leap indicator 3 (unsynchronised).
    assert_eq!(parse_ntp_reply(&leap3, 0, 50), None, "leap indicator 3");
    let mut zero_tx = good.clone();
    zero_tx[40..48].copy_from_slice(&[0u8; 8]);
    assert_eq!(parse_ntp_reply(&zero_tx, 0, 50), None, "zero transmit time");

    // IMF-fixdate with GMT.
    assert_eq!(
        parse_http_date("Thu, 19 Nov 2026 12:00:00 GMT"),
        Some(1795089600000)
    );
    // Bad dates give None.
    assert_eq!(parse_http_date("Thu, 19 Nov 2026 12:00:00"), None, "no GMT");
    assert_eq!(
        parse_http_date("Thu, 19 Nov 2026 12:00:00 EST"),
        None,
        "not GMT"
    );
    assert_eq!(
        parse_http_date("Thu, 19 Nod 2026 12:00:00 GMT"),
        None,
        "bad month"
    );
    assert_eq!(
        parse_http_date("Mon, 19 Nov 2026 12:00:00 GMT"),
        None,
        "wrong weekday"
    );
    assert_eq!(
        parse_http_date("Thu, 31 Feb 2026 12:00:00 GMT"),
        None,
        "bad day"
    );
    assert_eq!(
        parse_http_date("19 Nov 2026 12:00:00 GMT"),
        None,
        "no day name"
    );
    assert_eq!(parse_http_date(""), None);
}

#[test]
fn r24_monotonic_between_checks() {
    let anchor = Anchor {
        utc: 5_000_000,
        mono: 1_000,
        boot_id: "b0".to_string(),
    };
    // now = anchor + elapsed.
    assert_eq!(now(Some(&anchor), 3_500, "b0", None), Some(5_002_500));
    // Never below floor.
    assert_eq!(
        now(Some(&anchor), 3_500, "b0", Some(5_004_000)),
        Some(5_004_000)
    );
    // Another boot id gives None.
    assert_eq!(now(Some(&anchor), 3_500, "b1", None), None);
    // No anchor gives None.
    assert_eq!(now(None, 3_500, "b0", None), None);

    // The anchor produced by combine feeds now on the same boot.
    let samples = vec![
        ntp("p0", 1_000_000, 0),
        ntp("p1", 1_000_100, 100),
        https("s0", 1_000_150, 0),
        https("s1", 1_000_250, 100),
    ];
    let a = combine(&samples, 100, "b0").expect("anchor");
    assert_eq!(now(Some(&a), 2_100, "b0", None), Some(a.utc + 2_000));
}

#[test]
fn r26_offline_does_not_end_early() {
    // Core part: with no anchor the core gives no trusted time, even with a floor.
    assert_eq!(now(None, 10_000, "b0", Some(12_345)), None);
}

#[test]
fn r52_http_date_non_ascii_does_not_panic() {
    // Regression (lead review): a 29-byte header with a multi-byte character gives None, not a panic.
    assert_eq!(
        lockdown_core::time::parse_http_date("Thu, 19 Nov 2026 12:00:0\u{e9}GMT"),
        None
    );
    assert_eq!(
        lockdown_core::time::parse_http_date("Th\u{e9}, 19 Nov 2026 12:00:00 GM"),
        None
    );
}

#[test]
fn r52_ntp_era_rollover() {
    // Regression (lead review): 2036-02-07T06:28:16Z is NTP second 0 of era 1.
    let mut r = [0u8; 48];
    r[0] = 0x24;
    r[1] = 2;
    r[32..36].copy_from_slice(&1u32.to_be_bytes());
    r[40..44].copy_from_slice(&1u32.to_be_bytes());
    let (utc, _) = lockdown_core::time::parse_ntp_reply(&r, 0, 0).expect("valid reply");
    assert_eq!(utc, 2_085_978_496_000 + 1000);
}

// ---------------------------------------------------------------- R26, R27 addendum (21 Nov 2026)

mod offline_bound {
    use lockdown_core::model::{AppList, EndRule, ListKind, Os, Repeat, Schedule, State};
    use lockdown_core::policy::{enforcing_lists, PolicyInput};
    use lockdown_core::time::{ended_by, lower_bound};

    const T0: i64 = 1_700_000_000_000;
    const MIN: i64 = 60_000;
    const BOOT: &str = "boot-2";

    fn timed(start: i64, end: i64) -> Schedule {
        Schedule {
            id: "s1".to_string(),
            list_id: "l1".to_string(),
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

    /// How many lists enforce with trusted time unknown, given the saved instant.
    fn enforcing_offline(s: Schedule, last_trusted: Option<i64>) -> usize {
        let state = State {
            lists: vec![AppList {
                id: "l1".to_string(),
                name: "Focus".to_string(),
                kind: ListKind::Allow,
                apps: Vec::new(),
            }],
            schedules: vec![s],
            last_trusted,
            ..State::default()
        };
        let input = PolicyInput {
            state: &state,
            now: None,
            boot_id: BOOT,
            os: Os::Windows,
            install_dir: "",
            windows_dir: lockdown_core::model::DEFAULT_WINDOWS_DIR,
            chrome_hashes: &[],
            host_hashes: &[],
        };
        enforcing_lists(&input).len()
    }

    #[test]
    fn r27_bound_adds_awake_time_less_a_margin() {
        // 20 min awake: 1200 ms (0.1 %) come off.
        assert_eq!(
            lower_bound(Some(T0), 5_000, 5_000 + 20 * MIN),
            Some(T0 + 20 * MIN - 1_200)
        );
        // A partial second still loses at least 1 ms: never ahead of the real time.
        assert_eq!(lower_bound(Some(T0), 0, 500), Some(T0 + 499));
        assert_eq!(lower_bound(Some(T0), 7, 7), Some(T0));
    }

    #[test]
    fn r35_bad_readings_give_no_bound() {
        assert_eq!(lower_bound(None, 0, 20 * MIN), None, "nothing saved");
        assert_eq!(
            lower_bound(Some(T0), 10_000, 9_999),
            None,
            "the clock went back"
        );
        assert_eq!(
            lower_bound(Some(T0), -1, 20 * MIN),
            None,
            "negative reading"
        );
        assert_eq!(
            lower_bound(Some(i64::MAX - 10), 0, 20 * MIN),
            None,
            "overflow"
        );
    }

    #[test]
    fn r27_offline_bound_past_end_ends_block() {
        assert_eq!(
            enforcing_offline(timed(T0, T0 + 25 * MIN), Some(T0 + 25 * MIN)),
            0
        );
        assert!(ended_by(
            &timed(T0, T0 + 25 * MIN),
            Some(T0 + 26 * MIN),
            BOOT
        ));
    }

    #[test]
    fn r26_offline_bound_before_end_keeps_block() {
        assert_eq!(
            enforcing_offline(timed(T0, T0 + 25 * MIN), Some(T0 + 24 * MIN)),
            1
        );
        assert_eq!(enforcing_offline(timed(T0, T0 + 25 * MIN), None), 1);
    }

    #[test]
    fn r08_until_restart_ignores_the_bound() {
        let mut s = timed(T0, T0);
        s.end = EndRule::UntilRestart {
            boot_id: BOOT.to_string(),
        };
        assert!(!ended_by(&s, Some(T0 + 1000 * MIN), BOOT));
        assert_eq!(enforcing_offline(s, Some(T0 + 1000 * MIN)), 1);
    }

    #[test]
    fn r27_repeating_block_ends_only_after_its_last_occurrence() {
        let mut s = timed(T0, T0 + 25 * MIN);
        s.repeat = Some(Repeat::Daily {
            until: T0 + 3 * 1440 * MIN,
        });
        assert!(!ended_by(&s, Some(T0 + 26 * MIN), BOOT));
        assert_eq!(enforcing_offline(s.clone(), Some(T0 + 26 * MIN)), 1);
        assert!(ended_by(&s, Some(T0 + 10 * 1440 * MIN), BOOT));
    }
}
